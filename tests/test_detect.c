#include "detect.h"

#include <stdlib.h>
#include <string.h>

#include "check.h"

#define SEC USEC_PER_SEC
#define START (INT64_C(1767225600) * SEC)

static struct detectors start(size_t table_size)
{
    struct detect_config config = {
        .scan_ports = 5,
        .scan_window_us = 10 * SEC,
        .flood_syns = 5,
        .flood_window_us = 10 * SEC,
        .cooldown_us = 60 * SEC,
        .table_size = table_size,
    };
    struct detectors d;
    if (!detectors_init(&d, &config))
        abort();
    return d;
}

static struct ip_addr ip(uint8_t last)
{
    return (struct ip_addr){.version = 4, .bytes = {192, 0, 2, last}};
}

static struct packet tcp(uint8_t src, uint16_t src_port, uint8_t dst,
                         uint16_t dst_port, uint8_t flags)
{
    return (struct packet){
        .has_ip = true,
        .has_tcp = true,
        .src = ip(src),
        .dst = ip(dst),
        .src_port = src_port,
        .dst_port = dst_port,
        .tcp_flags = flags,
    };
}

static struct packet arp(uint8_t sender, uint8_t mac)
{
    return (struct packet){
        .has_arp = true,
        .arp_sender_ip = ip(sender),
        .arp_sender_mac = {2, 0, 0, 0, 0, mac},
    };
}

static bool probe(struct detectors *d, uint8_t src, uint16_t port,
                  uint8_t flags, int64_t now, struct alert *alert)
{
    struct packet p = tcp(src, 40000, 100, port, flags);
    return check_port_scan(d, &p, now, alert);
}

static void test_scan_at_threshold(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!probe(&d, 1, port, TCP_SYN, START, &a));
    CHECK(probe(&d, 1, 5, TCP_SYN, START + 1, &a));
    CHECK(a.type == ALERT_PORT_SCAN && a.count == 5);
    CHECK(a.time_us == START + 1);
    CHECK(a.address.bytes[3] == 1);
    detectors_free(&d);
}

static void test_scan_counts_distinct_ports_per_source(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (int i = 0; i < 100; i++)
        CHECK(!probe(&d, 1, 443, TCP_SYN, START + i, &a));
    for (uint8_t src = 2; src < 12; src++)
        CHECK(!probe(&d, src, src, TCP_SYN, START, &a));
    detectors_free(&d);
}

static void test_scan_window(void)
{
    struct detectors d = start(16);
    struct alert a;
    /* One port every 3 seconds puts at most 4 in any 10 second window. */
    for (uint16_t i = 0; i < 50; i++)
        CHECK(!probe(&d, 1, i, TCP_SYN, START + i * 3 * SEC, &a));

    /* A port seen exactly 10 seconds ago still counts. */
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!probe(&d, 2, port, TCP_SYN, START, &a));
    CHECK(probe(&d, 2, 5, TCP_SYN, START + 10 * SEC, &a));
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!probe(&d, 3, port, TCP_SYN, START, &a));
    CHECK(!probe(&d, 3, 5, TCP_SYN, START + 10 * SEC + 1, &a));
    detectors_free(&d);
}

static void test_scan_flags(void)
{
    struct detectors d = start(16);
    struct alert a;
    const uint8_t ignored[] = {TCP_ACK, TCP_SYN | TCP_ACK, TCP_RST,
                               TCP_FIN | TCP_ACK};
    for (size_t i = 0; i < sizeof(ignored); i++)
        for (uint16_t port = 0; port < 50; port++)
            CHECK(!probe(&d, 1, port, ignored[i], START, &a));

    /* NULL, FIN and Xmas (FIN, PSH, URG) scans count like SYN scans. */
    const uint8_t counted[] = {0, TCP_FIN, 0x29};
    for (size_t i = 0; i < sizeof(counted); i++) {
        uint8_t src = (uint8_t)(10 + i);
        for (uint16_t port = 1; port <= 4; port++)
            CHECK(!probe(&d, src, port, counted[i], START, &a));
        CHECK(probe(&d, src, 5, counted[i], START, &a));
    }
    detectors_free(&d);
}

/* Sends one segment through the scan detector. */
static bool scan_tcp(struct detectors *d, struct packet p, uint32_t seq,
                     uint32_t number)
{
    struct alert a;
    p.tcp_seq = seq;
    p.tcp_ack = number;
    return check_port_scan(d, &p, START, &a);
}

/* Client 1 connects to a port of a server. */
static bool scan_connect(struct detectors *d, uint8_t server, uint16_t port)
{
    bool alert = scan_tcp(d, tcp(1, 40000, server, port, TCP_SYN), 0, 0);
    alert |= scan_tcp(d, tcp(server, port, 1, 40000, TCP_SYN | TCP_ACK), 7000, 1);
    alert |= scan_tcp(d, tcp(1, 40000, server, port, TCP_ACK), 1, 7001);
    return alert;
}

static void test_scan_ignores_completed_handshakes(void)
{
    struct detectors d = start(16);
    for (uint16_t port = 1; port <= 100; port++) {
        CHECK(!scan_connect(&d, 100, port));
        CHECK(!scan_connect(&d, (uint8_t)(100 + port), (uint16_t)(port + 200)));
    }

    /* A connect scan finishes the handshake on open ports. The closed ones
     * still give it away. */
    for (uint16_t port = 1; port <= 4; port++) {
        CHECK(!scan_connect(&d, 100, (uint16_t)(1000 + port)));
        CHECK(!scan_tcp(&d, tcp(1, 40000, 100, port, TCP_SYN), 0, 0));
        CHECK(!scan_tcp(&d, tcp(100, port, 1, 40000, TCP_RST | TCP_ACK), 0, 1));
    }
    CHECK(scan_tcp(&d, tcp(1, 40000, 100, 5, TCP_SYN), 0, 0));
    detectors_free(&d);
}

static void test_scan_ignores_parallel_connections(void)
{
    /* Two connections at once to each port. All of them finish, the second one
     * first on every other port. */
    struct detectors d = start(16);
    for (uint16_t port = 1; port <= 100; port++) {
        uint16_t first = port % 2 == 0 ? 40000 : 40001;
        uint16_t second = port % 2 == 0 ? 40001 : 40000;
        CHECK(!scan_tcp(&d, tcp(1, 40000, 100, port, TCP_SYN), 0, 0));
        CHECK(!scan_tcp(&d, tcp(1, 40001, 100, port, TCP_SYN), 500, 0));
        CHECK(!scan_tcp(&d, tcp(100, port, 1, 40000, TCP_SYN | TCP_ACK), 7000, 1));
        CHECK(!scan_tcp(&d, tcp(100, port, 1, 40001, TCP_SYN | TCP_ACK), 9000,
                        501));
        CHECK(!scan_tcp(&d, tcp(1, first, 100, port, TCP_ACK), 1,
                        first == 40000 ? 7001 : 9001));
        CHECK(!scan_tcp(&d, tcp(1, second, 100, port, TCP_ACK), 1,
                        second == 40000 ? 7001 : 9001));
    }
    CHECK(table_count(d.scan_sources) == 1);
    detectors_free(&d);
}

static void test_scan_in_one_direction_only(void)
{
    /* Without the server's side there is no proof that a handshake finished, so
     * the ports count. */
    struct detectors d = start(16);
    for (uint16_t port = 1; port <= 4; port++) {
        CHECK(!scan_tcp(&d, tcp(1, 40000, 100, port, TCP_SYN), 0, 0));
        CHECK(!scan_tcp(&d, tcp(1, 40000, 100, port, TCP_ACK), 1, 7001));
    }
    CHECK(scan_tcp(&d, tcp(1, 40000, 100, 5, TCP_SYN), 0, 0));
    detectors_free(&d);
}

static void test_scan_is_not_hidden_by_a_helper(void)
{
    /* The scanner also connects to the same port of a server that helps it,
     * before or after the probe. That must not erase the probe. */
    struct detectors d = start(16);
    for (uint16_t port = 1; port <= 4; port++) {
        struct packet probe_syn = tcp(1, 40000, 100, port, TCP_SYN);
        CHECK(!scan_tcp(&d, probe_syn, 0, 0));
        CHECK(!scan_connect(&d, 200, port));
        CHECK(!scan_tcp(&d, tcp(1, 40000, 200, port, TCP_SYN), 0, 0));
        CHECK(!scan_tcp(&d, probe_syn, 0, 0));
        CHECK(!scan_connect(&d, 200, port));
    }
    CHECK(scan_tcp(&d, tcp(1, 40000, 100, 5, TCP_SYN), 0, 0));
    detectors_free(&d);

    /* The probe is sent while the connection to the helper is being made. */
    d = start(16);
    for (uint16_t port = 1; port <= 4; port++) {
        CHECK(!scan_tcp(&d, tcp(1, 40000, 200, port, TCP_SYN), 0, 0));
        CHECK(!scan_tcp(&d, tcp(1, 40000, 100, port, TCP_SYN), 0, 0));
        CHECK(!scan_tcp(&d, tcp(200, port, 1, 40000, TCP_SYN | TCP_ACK), 7000, 1));
        CHECK(!scan_tcp(&d, tcp(1, 40000, 200, port, TCP_ACK), 1, 7001));
    }
    CHECK(scan_tcp(&d, tcp(1, 40000, 100, 5, TCP_SYN), 0, 0));
    detectors_free(&d);
}

static void test_scan_cooldown(void)
{
    struct detectors d = start(16);
    struct alert a;
    int alerts = 0;
    for (uint16_t port = 0; port < 1000; port++)
        alerts += probe(&d, 1, port, TCP_SYN, START, &a);
    CHECK(alerts == 1);
    for (uint16_t port = 0; port < 5; port++)
        alerts += probe(&d, 1, port, TCP_SYN, START + 60 * SEC, &a);
    CHECK(alerts == 2);
    detectors_free(&d);
}

static void test_scan_clock_going_backwards(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!probe(&d, 1, port, TCP_SYN, START - port, &a));
    CHECK(probe(&d, 1, 5, TCP_SYN, START - 5, &a));

    /* One packet from the far future must not silence the source for good. */
    for (uint16_t port = 1; port <= 5; port++)
        probe(&d, 2, port, TCP_SYN, START * 100, &a);
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!probe(&d, 2, port, TCP_SYN, START, &a));
    CHECK(probe(&d, 2, 5, TCP_SYN, START, &a));
    detectors_free(&d);
}

static void test_scan_full_table(void)
{
    struct detectors d = start(2);
    struct alert a;
    /* Three sources take turns in a table of two, so each one is forgotten
     * before it comes back. That is a miss, and it has to be counted. */
    for (uint16_t port = 1; port <= 20; port++)
        for (uint8_t src = 1; src <= 3; src++)
            CHECK(!probe(&d, src, port, TCP_SYN, START, &a));
    CHECK(detectors_evictions(&d) == 58);
    CHECK(table_count(d.scan_sources) == 2);
    detectors_free(&d);
}

static bool syn(struct detectors *d, uint8_t client, uint16_t port, int64_t now,
                struct alert *alert)
{
    struct packet p = tcp(client, port, 100, 80, TCP_SYN);
    return check_syn_flood(d, &p, now, alert);
}

static void syn_ack(struct detectors *d, uint8_t client, uint16_t port,
                    uint32_t seq, int64_t now)
{
    struct alert a;
    struct packet p = tcp(100, 80, client, port, TCP_SYN | TCP_ACK);
    p.tcp_seq = seq;
    CHECK(!check_syn_flood(d, &p, now, &a));
}

static void ack(struct detectors *d, uint8_t client, uint16_t port,
                uint32_t number, int64_t now)
{
    struct alert a;
    struct packet p = tcp(client, port, 100, 80, TCP_ACK);
    p.tcp_ack = number;
    CHECK(!check_syn_flood(d, &p, now, &a));
}

static void reset(struct detectors *d, struct packet p, uint32_t seq,
                  uint32_t number)
{
    struct alert a;
    p.tcp_seq = seq;
    p.tcp_ack = number;
    CHECK(!check_syn_flood(d, &p, START, &a));
}

static struct packet from_client(uint16_t port, uint8_t flags)
{
    return tcp(1, port, 100, 80, flags);
}

static struct packet from_server(uint16_t port, uint8_t flags)
{
    return tcp(100, 80, 1, port, flags);
}

static void test_flood_at_threshold(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint8_t client = 1; client <= 4; client++)
        CHECK(!syn(&d, client, 5000, START, &a));
    CHECK(syn(&d, 5, 5000, START, &a));
    CHECK(a.type == ALERT_SYN_FLOOD && a.count == 5 && a.port == 80);
    CHECK(a.address.bytes[3] == 100);

    int alerts = 0;
    for (uint16_t port = 0; port < 1000; port++)
        alerts += syn(&d, 6, port, START + SEC, &a);
    CHECK(alerts == 0); /* cooldown */
    detectors_free(&d);
}

static void test_flood_ignores_completed_handshakes(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 500; port++) {
        CHECK(!syn(&d, 1, port, START, &a));
        syn_ack(&d, 1, port, UINT32_MAX, START); /* wraps around to 0 */
        ack(&d, 1, port, 0, START);
    }
    detectors_free(&d);
}

static void test_flood_is_not_hidden_by_false_acks(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 4; port++) {
        CHECK(!syn(&d, 1, port, START, &a));
        ack(&d, 1, port, 1, START); /* the server has not answered */
        syn_ack(&d, 1, port, 7000, START);
        ack(&d, 1, port, 7000, START); /* 7001 would be right */
    }
    CHECK(syn(&d, 1, 5, START, &a));
    detectors_free(&d);
}

static void test_flood_allows_for_missed_packets(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 100; port++) {
        /* The SYN is seen again after the SYN-ACK. */
        CHECK(!syn(&d, 1, port, START, &a));
        syn_ack(&d, 1, port, 7000, START);
        CHECK(!syn(&d, 1, port, START, &a));
        ack(&d, 1, port, 7001, START);
        /* The final ACK was not captured, but a later one was. */
        CHECK(!syn(&d, 2, port, START, &a));
        syn_ack(&d, 2, port, UINT32_MAX - 10, START);
        ack(&d, 2, port, 1000, START);
    }

    /* An ACK far ahead is a guess, and a SYN with a new sequence number is a
     * new attempt that the old SYN-ACK does not answer. */
    CHECK(!syn(&d, 3, 1, START, &a));
    syn_ack(&d, 3, 1, 7000, START);
    ack(&d, 3, 1, 7001 + 65536, START);
    for (uint16_t port = 2; port <= 4; port++) {
        struct packet p = tcp(3, port, 100, 80, TCP_SYN);
        CHECK(!check_syn_flood(&d, &p, START, &a));
        syn_ack(&d, 3, port, 7000, START);
        p.tcp_seq = 500;
        CHECK(!check_syn_flood(&d, &p, START, &a));
        ack(&d, 3, port, 7001, START);
    }
    CHECK(syn(&d, 3, 5, START, &a));
    detectors_free(&d);
}

/* The SYNs in these tests have sequence number 0, so 1 confirms them. */
static void test_flood_ignores_reset_handshakes(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 100; port++) {
        /* The port is closed. */
        CHECK(!syn(&d, 1, port, START, &a));
        reset(&d, from_server(port, TCP_RST | TCP_ACK), 0, 1);
        /* The client gives up after the SYN-ACK. */
        CHECK(!syn(&d, 1, port, START, &a));
        syn_ack(&d, 1, port, 7000, START);
        reset(&d, from_client(port, TCP_RST), 1, 0);
        /* The server gives up after its SYN-ACK. */
        CHECK(!syn(&d, 1, port, START, &a));
        syn_ack(&d, 1, port, 7000, START);
        reset(&d, from_server(port, TCP_RST), 7001, 0);
    }
    detectors_free(&d);
}

static void test_flood_is_not_hidden_by_false_resets(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 4; port++) {
        CHECK(!syn(&d, 1, port, START, &a));
        reset(&d, from_client(port, TCP_RST), 1, 0); /* before any answer */
        reset(&d, from_server(port, TCP_RST), 1, 1); /* no ACK flag */
        reset(&d, from_server(port, TCP_RST | TCP_ACK), 0, 2);
        syn_ack(&d, 1, port, 7000, START);
        reset(&d, from_client(port, TCP_RST), 2, 0);
        reset(&d, from_server(port, TCP_RST), 7000, 0);
    }
    CHECK(syn(&d, 1, 5, START, &a));
    detectors_free(&d);
}

static void test_flood_repeats_and_window(void)
{
    struct detectors d = start(16);
    struct alert a;
    /* A client that sends the same SYN again is still one attempt. */
    for (int i = 0; i < 50; i++)
        CHECK(!syn(&d, 1, 5000, START + i, &a));

    for (uint16_t i = 0; i < 50; i++)
        CHECK(!syn(&d, 2, i, START + (100 + i * 3) * SEC, &a));
    detectors_free(&d);
}

static void test_flood_window_edge(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!syn(&d, 1, port, START, &a));
    CHECK(syn(&d, 1, 5, START + 10 * SEC, &a));
    detectors_free(&d);

    d = start(16);
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!syn(&d, 1, port, START, &a));
    CHECK(!syn(&d, 1, 5, START + 10 * SEC + 1, &a));
    detectors_free(&d);
}

static void test_flood_clock_going_backwards(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!syn(&d, 1, port, START - port, &a));
    CHECK(syn(&d, 1, 5, START - 5, &a));
    /* Far outside the window and the cooldown, in the past. */
    for (uint16_t port = 1; port <= 4; port++)
        CHECK(!syn(&d, 1, port, START - 100 * SEC, &a));
    CHECK(!syn(&d, 1, 5, START - 200 * SEC, &a));
    detectors_free(&d);
}

/* The last byte of an IPv6 address and both bytes of a port must tell two keys
 * apart. Each half stays below the threshold. */
static void test_keys_use_the_whole_address_and_port(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint16_t i = 0; i < 8; i++) {
        struct packet p = tcp(1, i, 100, i % 2 == 0 ? 80 : 80 + 256, TCP_SYN);
        CHECK(!check_syn_flood(&d, &p, START, &a));
    }
    for (uint16_t i = 0; i < 8; i++) {
        struct packet p = tcp(1, i, 100, i, TCP_SYN);
        p.src = (struct ip_addr){.version = 6, .bytes = {0x20, 1, 0x0D, 0xB8}};
        p.src.bytes[15] = (uint8_t)(i % 2);
        p.dst = p.src;
        p.dst.bytes[14] = 1;
        CHECK(!check_port_scan(&d, &p, START, &a));
        p.dst_port = 80;
        CHECK(!check_syn_flood(&d, &p, START, &a));
    }
    CHECK(table_count(d.scan_sources) == 2);
    CHECK(table_count(d.flood_targets) == 4);
    detectors_free(&d);
}

static void test_flood_counts_each_target_port(void)
{
    struct detectors d = start(64);
    struct alert a;
    for (uint16_t port = 1; port <= 50; port++) {
        struct packet p = tcp(1, 40000, 100, port, TCP_SYN);
        CHECK(!check_syn_flood(&d, &p, START, &a));
    }
    detectors_free(&d);
}

static void test_flood_full_table(void)
{
    struct detectors d = start(2);
    struct alert a;
    for (uint16_t port = 1; port <= 5; port++) {
        struct packet p = tcp(1, 40000, 100, port, TCP_SYN);
        CHECK(!check_syn_flood(&d, &p, START, &a));
    }
    CHECK(detectors_evictions(&d) == 3);
    detectors_free(&d);
}

static bool see_arp(struct detectors *d, uint8_t sender, uint8_t mac,
                    int64_t now, struct alert *alert)
{
    struct packet p = arp(sender, mac);
    return check_arp_spoof(d, &p, now, alert);
}

static void test_arp_change(void)
{
    struct detectors d = start(16);
    struct alert a;
    CHECK(!see_arp(&d, 1, 0x01, START, &a));
    CHECK(!see_arp(&d, 1, 0x01, START, &a));
    CHECK(!see_arp(&d, 2, 0x02, START, &a));
    CHECK(see_arp(&d, 1, 0x66, START + 5, &a));
    CHECK(a.type == ALERT_ARP_SPOOF && a.time_us == START + 5);
    CHECK(a.address.bytes[3] == 1);
    CHECK(a.old_mac[5] == 0x01 && a.new_mac[5] == 0x66);

    /* The two hosts keep answering in turn: one alert per cooldown. */
    CHECK(!see_arp(&d, 1, 0x01, START + 10, &a));
    CHECK(!see_arp(&d, 1, 0x66, START + 20, &a));
    CHECK(see_arp(&d, 1, 0x01, START + 61 * SEC, &a));
    detectors_free(&d);
}

static void test_arp_new_mac_during_cooldown(void)
{
    struct detectors d = start(16);
    struct alert a;
    CHECK(!see_arp(&d, 1, 0x01, START, &a));
    CHECK(see_arp(&d, 1, 0x02, START + 1 * SEC, &a));
    /* Someone else takes the address before the cooldown ends. */
    CHECK(see_arp(&d, 1, 0x66, START + 30 * SEC, &a));
    CHECK(a.old_mac[5] == 0x02 && a.new_mac[5] == 0x66);
    for (int i = 31; i < 200; i++)
        CHECK(!see_arp(&d, 1, 0x66, START + i * SEC, &a));
    detectors_free(&d);
}

static void test_arp_known_mac_held_after_cooldown(void)
{
    struct detectors d = start(16);
    struct alert a;
    CHECK(!see_arp(&d, 1, 0x01, START, &a));
    CHECK(see_arp(&d, 1, 0x66, START, &a));
    /* Going back to a MAC already in the report waits for the cooldown. */
    for (int i = 1; i < 60; i++)
        CHECK(!see_arp(&d, 1, 0x01, START + i * SEC, &a));
    CHECK(see_arp(&d, 1, 0x01, START + 60 * SEC, &a));
    CHECK(a.old_mac[5] == 0x66 && a.new_mac[5] == 0x01);
    detectors_free(&d);
}

static void test_arp_alerts_are_limited(void)
{
    struct detectors d = start(16);
    struct alert a;
    int alerts = 0;
    for (int i = 0; i < 60; i++) /* two hosts in turn */
        alerts += see_arp(&d, 1, (uint8_t)(1 + i % 2), START + i, &a);
    CHECK(alerts == 1);

    alerts = 0;
    for (int i = 0; i < 200; i++) /* a new MAC every time */
        alerts += see_arp(&d, 2, (uint8_t)i, START + i, &a);
    CHECK(alerts == 3);
    detectors_free(&d);
}

static void test_arp_full_table(void)
{
    struct detectors d = start(2);
    struct alert a;
    CHECK(!see_arp(&d, 1, 0x01, START, &a));
    CHECK(!see_arp(&d, 2, 0x02, START, &a));
    CHECK(!see_arp(&d, 3, 0x03, START, &a));
    /* The first binding is gone, so this change cannot be noticed. */
    CHECK(!see_arp(&d, 1, 0x66, START, &a));
    CHECK(detectors_evictions(&d) == 2);
    detectors_free(&d);
}

static void test_arp_probe_is_ignored(void)
{
    struct detectors d = start(16);
    struct alert a;
    for (uint8_t mac = 1; mac < 10; mac++) {
        struct packet p = arp(0, mac);
        memset(p.arp_sender_ip.bytes, 0, 4);
        CHECK(!check_arp_spoof(&d, &p, START, &a));
    }
    detectors_free(&d);
}

static void test_packet_time(void)
{
    CHECK(packet_time(5, 7) == 5000007);
    CHECK(packet_time(5, 999999) == 5999999);
    CHECK(packet_time(5, 1000000) == 5000000);
    CHECK(packet_time(5, -1) == 5000000);
    CHECK(packet_time(-1, 0) == 0);
    int64_t last = INT64_C(253402300799) * SEC;
    CHECK(packet_time(INT64_C(253402300799), 0) == last);
    CHECK(packet_time(INT64_MAX, 0) == last);
    CHECK(packet_time(INT64_MIN, INT64_MIN) == 0);
}

static void test_other_packets_are_ignored(void)
{
    struct detectors d = start(16);
    struct alert a;
    struct packet p = {0};
    CHECK(!check_port_scan(&d, &p, START, &a));
    CHECK(!check_syn_flood(&d, &p, START, &a));
    CHECK(!check_arp_spoof(&d, &p, START, &a));
    CHECK(table_count(d.scan_sources) == 0);
    CHECK(table_count(d.flood_targets) == 0);
    CHECK(table_count(d.arp_bindings) == 0);
    detectors_free(&d);
}

int main(void)
{
    test_scan_at_threshold();
    test_scan_counts_distinct_ports_per_source();
    test_scan_window();
    test_scan_flags();
    test_scan_ignores_completed_handshakes();
    test_scan_ignores_parallel_connections();
    test_scan_in_one_direction_only();
    test_scan_is_not_hidden_by_a_helper();
    test_scan_cooldown();
    test_scan_clock_going_backwards();
    test_scan_full_table();
    test_flood_at_threshold();
    test_flood_ignores_completed_handshakes();
    test_flood_is_not_hidden_by_false_acks();
    test_flood_allows_for_missed_packets();
    test_flood_ignores_reset_handshakes();
    test_flood_is_not_hidden_by_false_resets();
    test_flood_repeats_and_window();
    test_flood_window_edge();
    test_flood_clock_going_backwards();
    test_keys_use_the_whole_address_and_port();
    test_flood_counts_each_target_port();
    test_flood_full_table();
    test_arp_change();
    test_arp_new_mac_during_cooldown();
    test_arp_known_mac_held_after_cooldown();
    test_arp_alerts_are_limited();
    test_arp_full_table();
    test_arp_probe_is_ignored();
    test_packet_time();
    test_other_packets_are_ignored();
    return check_result();
}
