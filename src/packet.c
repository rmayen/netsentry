#include "packet.h"

#include <string.h>

#define ETHERNET_HEADER_LEN 14
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806
#define ETHERTYPE_IPV6 0x86DD

#define ARP_LEN 28
#define ARP_HARDWARE_ETHERNET 1

#define IPV4_MIN_HEADER_LEN 20
#define IPV4_MORE_FRAGMENTS 0x2000
#define IPV4_FRAGMENT_OFFSET 0x1FFF
#define IPV6_HEADER_LEN 40

#define PROTO_TCP 6
#define PROTO_UDP 17

#define TCP_MIN_HEADER_LEN 20
#define UDP_HEADER_LEN 8
#define DNS_PORT 53

static size_t min_size(size_t a, size_t b)
{
    return a < b ? a : b;
}

static void set_ipv4(struct ip_addr *addr, const uint8_t *bytes)
{
    memset(addr, 0, sizeof(*addr));
    addr->version = 4;
    memcpy(addr->bytes, bytes, 4);
}

static void set_ipv6(struct ip_addr *addr, const uint8_t *bytes)
{
    addr->version = 6;
    memcpy(addr->bytes, bytes, 16);
}

static enum parse_status parse_tcp(const uint8_t *data, size_t captured,
                                   size_t length, struct packet *out)
{
    enum parse_status status =
        check_bounds(TCP_MIN_HEADER_LEN, captured, length);
    if (status != PARSE_OK)
        return status;

    /*
     * The data offset counts 32-bit words. We do not read TCP options, so it is
     * fine if they were not captured, but they must fit in the segment. A
     * first fragment may legally end inside the options.
     */
    size_t header_len = (size_t)(data[12] >> 4) * 4;
    if (header_len < TCP_MIN_HEADER_LEN)
        return PARSE_MALFORMED;
    if (header_len > length && !out->is_fragment)
        return PARSE_MALFORMED;

    out->src_port = read_be16(data);
    out->dst_port = read_be16(data + 2);
    out->tcp_seq = read_be32(data + 4);
    out->tcp_ack = read_be32(data + 8);
    out->tcp_flags = data[13];
    out->has_tcp = true;
    return PARSE_OK;
}

static enum parse_status parse_udp(const uint8_t *data, size_t captured,
                                   size_t length, struct packet *out)
{
    enum parse_status status = check_bounds(UDP_HEADER_LEN, captured, length);
    if (status != PARSE_OK)
        return status;

    /* In a first fragment the UDP length covers the whole datagram, so it is
     * larger than what this fragment holds. */
    size_t udp_len = read_be16(data + 4);
    if (udp_len < UDP_HEADER_LEN)
        return PARSE_MALFORMED;
    if (udp_len > length && !out->is_fragment)
        return PARSE_MALFORMED;

    out->src_port = read_be16(data);
    out->dst_port = read_be16(data + 2);
    out->has_udp = true;

    if (out->dst_port != DNS_PORT || out->is_fragment)
        return PARSE_OK;

    return parse_dns_query(data + UDP_HEADER_LEN,
                           min_size(captured, udp_len) - UDP_HEADER_LEN,
                           udp_len - UDP_HEADER_LEN, &out->dns, &out->has_dns);
}

static enum parse_status parse_transport(uint8_t protocol, const uint8_t *data,
                                         size_t captured, size_t length,
                                         struct packet *out)
{
    if (protocol == PROTO_TCP)
        return parse_tcp(data, captured, length, out);
    if (protocol == PROTO_UDP)
        return parse_udp(data, captured, length, out);
    return PARSE_OK; /* ICMP and others: the IP layer is all we need */
}

static enum parse_status parse_ipv4(const uint8_t *data, size_t captured,
                                    struct packet *out)
{
    if (captured < IPV4_MIN_HEADER_LEN)
        return PARSE_TRUNCATED;

    size_t header_len = (size_t)(data[0] & 0x0F) * 4;
    size_t total_len = read_be16(data + 2);
    if (data[0] >> 4 != 4 || header_len < IPV4_MIN_HEADER_LEN ||
        total_len < header_len)
        return PARSE_MALFORMED;
    if (captured < header_len)
        return PARSE_TRUNCATED;

    set_ipv4(&out->src, data + 12);
    set_ipv4(&out->dst, data + 16);
    out->has_ip = true;

    uint16_t fragment = read_be16(data + 6);
    size_t fragment_offset = fragment & IPV4_FRAGMENT_OFFSET;
    out->is_fragment =
        fragment_offset != 0 || (fragment & IPV4_MORE_FRAGMENTS) != 0;

    /* Only the first fragment starts with a TCP or UDP header. Reading ports
     * from a later one would turn payload bytes into fake port numbers. */
    if (fragment_offset != 0)
        return PARSE_OK;

    /* Short Ethernet frames are padded, so trust total_len, not the frame. */
    return parse_transport(data[9], data + header_len,
                           min_size(captured, total_len) - header_len,
                           total_len - header_len, out);
}

static bool is_ipv6_extension(uint8_t next_header)
{
    switch (next_header) {
    case 0:  /* hop-by-hop options */
    case 43: /* routing */
    case 44: /* fragment */
    case 51: /* authentication */
    case 60: /* destination options */
        return true;
    default:
        return false;
    }
}

static enum parse_status parse_ipv6(const uint8_t *data, size_t captured,
                                    struct packet *out)
{
    if (captured < IPV6_HEADER_LEN)
        return PARSE_TRUNCATED;
    if (data[0] >> 4 != 6)
        return PARSE_MALFORMED;

    size_t payload_len = read_be16(data + 4);
    uint8_t next_header = data[6];
    set_ipv6(&out->src, data + 8);
    set_ipv6(&out->dst, data + 24);
    out->has_ip = true;

    if (is_ipv6_extension(next_header))
        return PARSE_UNSUPPORTED;

    return parse_transport(next_header, data + IPV6_HEADER_LEN,
                           min_size(captured - IPV6_HEADER_LEN, payload_len),
                           payload_len, out);
}

static enum parse_status parse_arp(const uint8_t *data, size_t captured,
                                   struct packet *out)
{
    if (captured < ARP_LEN)
        return PARSE_TRUNCATED;

    if (read_be16(data) != ARP_HARDWARE_ETHERNET ||
        read_be16(data + 2) != ETHERTYPE_IPV4)
        return PARSE_UNSUPPORTED;
    if (data[4] != MAC_LEN || data[5] != 4)
        return PARSE_MALFORMED;

    memcpy(out->arp_sender_mac, data + 8, MAC_LEN);
    set_ipv4(&out->arp_sender_ip, data + 14);
    out->has_arp = true;
    return PARSE_OK;
}

enum parse_status parse_packet(const uint8_t *data, size_t captured,
                               struct packet *out)
{
    memset(out, 0, sizeof(*out));
    if (captured < ETHERNET_HEADER_LEN)
        return PARSE_TRUNCATED;

    const uint8_t *payload = data + ETHERNET_HEADER_LEN;
    size_t payload_len = captured - ETHERNET_HEADER_LEN;

    switch (read_be16(data + 12)) {
    case ETHERTYPE_IPV4:
        return parse_ipv4(payload, payload_len, out);
    case ETHERTYPE_IPV6:
        return parse_ipv6(payload, payload_len, out);
    case ETHERTYPE_ARP:
        return parse_arp(payload, payload_len, out);
    default:
        return PARSE_UNSUPPORTED;
    }
}
