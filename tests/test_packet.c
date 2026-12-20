#include "packet.h"

#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "frames.h"

/* Parses a copy of exactly len bytes on the heap, so AddressSanitizer and
 * Valgrind report any read past the end. */
static enum parse_status parse_copy(const uint8_t *frame, size_t len,
                                    struct packet *out)
{
    uint8_t *copy = malloc(len > 0 ? len : 1);
    if (copy == NULL)
        abort();
    memcpy(copy, frame, len);
    enum parse_status status = parse_packet(copy, len, out);
    free(copy);
    return status;
}

/* Parses frame with the byte at one offset replaced. */
static enum parse_status parse_with(const uint8_t *frame, size_t len, size_t at,
                                    uint8_t value, struct packet *out)
{
    uint8_t changed[256];
    memcpy(changed, frame, len);
    changed[at] = value;
    return parse_copy(changed, len, out);
}

static void test_tcp_over_ipv4(void)
{
    struct packet p;
    CHECK(parse_copy(frame_tcp4, sizeof(frame_tcp4), &p) == PARSE_OK);
    CHECK(p.has_ip && p.has_tcp);
    CHECK(!p.has_udp && !p.has_arp && !p.has_dns && !p.is_fragment);
    CHECK(p.src.version == 4 && p.dst.version == 4);
    CHECK(memcmp(p.src.bytes, (uint8_t[]){192, 0, 2, 10}, 4) == 0);
    CHECK(memcmp(p.dst.bytes, (uint8_t[]){198, 51, 100, 20}, 4) == 0);
    CHECK(p.src_port == 40000 && p.dst_port == 80);
    CHECK(p.tcp_seq == 0x01020304 && p.tcp_ack == 0x0A0B0C0D);
    CHECK(p.tcp_flags == TCP_SYN);
}

static void test_tcp_over_ipv6(void)
{
    struct packet p;
    CHECK(parse_copy(frame_tcp6, sizeof(frame_tcp6), &p) == PARSE_OK);
    CHECK(p.has_ip && p.has_tcp);
    CHECK(p.src.version == 6 && p.src.bytes[0] == 0x20 && p.src.bytes[15] == 1);
    CHECK(p.dst.bytes[15] == 2);
    CHECK(p.src_port == 40000 && p.dst_port == 443);
}

static void test_arp(void)
{
    struct packet p;
    CHECK(parse_copy(frame_arp, sizeof(frame_arp), &p) == PARSE_OK);
    CHECK(p.has_arp && !p.has_ip);
    CHECK(memcmp(p.arp_sender_mac, (uint8_t[]){2, 0, 0, 0, 0, 1}, 6) == 0);
    CHECK(memcmp(p.arp_sender_ip.bytes, (uint8_t[]){192, 0, 2, 1}, 4) == 0);

    /* Hardware type, protocol type, then the two address lengths. */
    size_t len = sizeof(frame_arp);
    CHECK(parse_with(frame_arp, len, IP_AT + 1, 6, &p) == PARSE_UNSUPPORTED);
    CHECK(parse_with(frame_arp, len, IP_AT + 2, 9, &p) == PARSE_UNSUPPORTED);
    CHECK(parse_with(frame_arp, len, IP_AT + 4, 8, &p) == PARSE_MALFORMED);
    CHECK(parse_with(frame_arp, len, IP_AT + 5, 16, &p) == PARSE_MALFORMED);
    CHECK(!p.has_arp);
}

static void test_dns_over_udp(void)
{
    struct packet p;
    CHECK(parse_copy(frame_dns4, sizeof(frame_dns4), &p) == PARSE_OK);
    CHECK(p.has_udp && p.has_dns);
    CHECK(strcmp(p.dns.name, "example.com") == 0);
    CHECK(p.dns.type == 1);

    /* The same payload to another port is not DNS. */
    CHECK(parse_with(frame_dns4, sizeof(frame_dns4), IPV4_L4_AT + 3, 54, &p) ==
          PARSE_OK);
    CHECK(p.has_udp && !p.has_dns);
}

/* Cutting a frame anywhere before its last needed byte must give TRUNCATED. */
static void test_every_truncation(void)
{
    struct packet p;
    for (size_t len = 0; len < sizeof(frame_tcp4); len++) {
        CHECK(parse_copy(frame_tcp4, len, &p) == PARSE_TRUNCATED);
        CHECK(!p.has_tcp);
    }
    for (size_t len = 0; len < sizeof(frame_tcp6); len++) {
        CHECK(parse_copy(frame_tcp6, len, &p) == PARSE_TRUNCATED);
        CHECK(!p.has_tcp);
    }
    for (size_t len = 0; len < sizeof(frame_arp); len++) {
        CHECK(parse_copy(frame_arp, len, &p) == PARSE_TRUNCATED);
        CHECK(!p.has_arp);
    }
    for (size_t len = 0; len < sizeof(frame_dns4); len++) {
        CHECK(parse_copy(frame_dns4, len, &p) == PARSE_TRUNCATED);
        CHECK(!p.has_dns);
        CHECK(p.has_udp == (len >= IPV4_L4_AT + 8));
    }
}

static void test_bad_ipv4_headers(void)
{
    struct packet p;
    size_t len = sizeof(frame_tcp4);

    CHECK(parse_with(frame_tcp4, len, IP_AT, 0x65, &p) == PARSE_MALFORMED);
    CHECK(parse_with(frame_tcp4, len, IP_AT, 0x44, &p) == PARSE_MALFORMED);
    CHECK(!p.has_ip);
    /* Total length shorter than the IP header, then than the TCP header. */
    CHECK(parse_with(frame_tcp4, len, IP_AT + 3, 19, &p) == PARSE_MALFORMED);
    CHECK(!p.has_ip);
    CHECK(parse_with(frame_tcp4, len, IP_AT + 3, 39, &p) == PARSE_MALFORMED);
    CHECK(p.has_ip && !p.has_tcp);
    /* A header length of 60 bytes is legal but is not in this frame. */
    uint8_t long_header[sizeof(frame_tcp4)];
    memcpy(long_header, frame_tcp4, len);
    long_header[IP_AT] = 0x4F;
    long_header[IP_AT + 3] = 80;
    CHECK(parse_copy(long_header, len, &p) == PARSE_TRUNCATED);
}

static void test_ipv4_options_move_the_ports(void)
{
    uint8_t frame[sizeof(frame_tcp4) + 4] = {0};
    memcpy(frame, frame_tcp4, IPV4_L4_AT);
    memcpy(frame + IPV4_L4_AT + 4, frame_tcp4 + IPV4_L4_AT, 20);
    frame[IP_AT] = 0x46;
    frame[IP_AT + 3] = 44;

    struct packet p;
    CHECK(parse_copy(frame, sizeof(frame), &p) == PARSE_OK);
    CHECK(p.has_tcp && p.src_port == 40000 && p.dst_port == 80);
}

static void test_ethernet_padding_is_not_payload(void)
{
    /* The IP packet says it has 10 bytes of TCP. The other 10 are in the frame,
     * but they are padding and must not be read as a TCP header. */
    struct packet p;
    CHECK(parse_with(frame_tcp4, sizeof(frame_tcp4), IP_AT + 3, 30, &p) ==
          PARSE_MALFORMED);
    CHECK(!p.has_tcp);
}

static void test_bad_tcp_and_udp_headers(void)
{
    struct packet p;
    size_t tcp_len = sizeof(frame_tcp4);
    size_t udp_len = sizeof(frame_dns4);

    /* TCP data offset below 5 words, and past the end of the segment. */
    CHECK(parse_with(frame_tcp4, tcp_len, IPV4_L4_AT + 12, 0x40, &p) ==
          PARSE_MALFORMED);
    CHECK(parse_with(frame_tcp4, tcp_len, IPV4_L4_AT + 12, 0x60, &p) ==
          PARSE_MALFORMED);
    CHECK(!p.has_tcp);
    /* UDP length below 8, and longer than the IP payload. */
    CHECK(parse_with(frame_dns4, udp_len, IPV4_L4_AT + 5, 7, &p) ==
          PARSE_MALFORMED);
    CHECK(parse_with(frame_dns4, udp_len, IPV4_L4_AT + 5, 38, &p) ==
          PARSE_MALFORMED);
    CHECK(!p.has_udp);
}

static void test_fragments(void)
{
    struct packet p;

    /* A later fragment has no header, so its bytes are not ports. */
    CHECK(parse_with(frame_tcp4, sizeof(frame_tcp4), IP_AT + 7, 1, &p) ==
          PARSE_OK);
    CHECK(p.has_ip && p.is_fragment && !p.has_tcp);

    /* Every bit of the 13-bit offset counts. */
    for (int bit = 0; bit < 13; bit++) {
        size_t at = bit < 8 ? IP_AT + 7 : IP_AT + 6;
        uint8_t value = (uint8_t)(1 << (bit % 8));
        CHECK(parse_with(frame_tcp4, sizeof(frame_tcp4), at, value, &p) ==
              PARSE_OK);
        CHECK(p.is_fragment && !p.has_tcp);
    }

    /* A first fragment has the header. Its data offset may point past it. */
    uint8_t first[sizeof(frame_tcp4)];
    memcpy(first, frame_tcp4, sizeof(first));
    first[IP_AT + 6] = 0x20;
    first[IPV4_L4_AT + 12] = 0x80;
    CHECK(parse_copy(first, sizeof(first), &p) == PARSE_OK);
    CHECK(p.is_fragment && p.has_tcp && p.dst_port == 80);

    /* A first fragment too small for the header is an evasion trick. */
    first[IP_AT + 3] = 28;
    CHECK(parse_copy(first, sizeof(first), &p) == PARSE_MALFORMED);
    CHECK(p.is_fragment && !p.has_tcp);

    /* "Don't fragment" alone does not make a fragment. */
    CHECK(parse_with(frame_tcp4, sizeof(frame_tcp4), IP_AT + 6, 0x40, &p) ==
          PARSE_OK);
    CHECK(!p.is_fragment && p.has_tcp);
}

static void test_ipv6_limits(void)
{
    struct packet p;
    size_t len = sizeof(frame_tcp6);

    CHECK(parse_with(frame_tcp6, len, IP_AT, 0x40, &p) == PARSE_MALFORMED);
    CHECK(parse_with(frame_tcp6, len, IP_AT + 5, 19, &p) == PARSE_MALFORMED);
    /* Hop-by-hop, routing, fragment, authentication, destination options. */
    const uint8_t extensions[] = {0, 43, 44, 51, 60};
    for (size_t i = 0; i < sizeof(extensions); i++) {
        CHECK(parse_with(frame_tcp6, len, IP_AT + 6, extensions[i], &p) ==
              PARSE_UNSUPPORTED);
        CHECK(p.has_ip && !p.has_tcp);
    }
    /* ICMPv6 */
    CHECK(parse_with(frame_tcp6, len, IP_AT + 6, 58, &p) == PARSE_OK);
    CHECK(p.has_ip && !p.has_tcp);
}

static void test_unknown_ethertype(void)
{
    struct packet p;
    CHECK(parse_with(frame_tcp4, sizeof(frame_tcp4), 12, 0x81, &p) ==
          PARSE_UNSUPPORTED);
    CHECK(!p.has_ip);
}

int main(void)
{
    test_tcp_over_ipv4();
    test_tcp_over_ipv6();
    test_arp();
    test_dns_over_udp();
    test_every_truncation();
    test_bad_ipv4_headers();
    test_ipv4_options_move_the_ports();
    test_ethernet_padding_is_not_payload();
    test_bad_tcp_and_udp_headers();
    test_fragments();
    test_ipv6_limits();
    test_unknown_ethertype();
    return check_result();
}
