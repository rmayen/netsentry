#ifndef NETSENTRY_PACKET_H
#define NETSENTRY_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bytes.h"
#include "dns.h"

#define MAC_LEN 6

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_ACK 0x10

/* An IPv4 address uses the first 4 bytes and leaves the rest zero. */
struct ip_addr {
    uint8_t version; /* 4 or 6 */
    uint8_t bytes[16];
};

/*
 * The decoded packet. A has_ flag is set only after that layer passed all its
 * checks, so the fields below it are safe to use whenever the flag is set,
 * even if a later layer failed.
 */
struct packet {
    bool has_arp;
    bool has_ip;
    bool has_tcp;
    bool has_udp;
    bool has_dns;
    bool is_fragment;

    uint8_t arp_sender_mac[MAC_LEN];
    struct ip_addr arp_sender_ip;

    struct ip_addr src;
    struct ip_addr dst;
    uint16_t src_port;
    uint16_t dst_port;

    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t tcp_flags;

    struct dns_query dns;
};

/* Decodes one Ethernet frame. Reads at most captured bytes from data. */
enum parse_status parse_packet(const uint8_t *data, size_t captured,
                               struct packet *out);

#endif
