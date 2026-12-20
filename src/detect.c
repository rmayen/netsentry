#include "detect.h"

#include <string.h>

/* When this key last raised an alert. */
struct cooldown {
    bool alerted;
    int64_t alerted_at;
};

struct seen_port {
    int64_t seen_at;
    uint16_t port;
};

/* State for one source address. ports has room for config.scan_ports items,
 * because reaching that number raises the alert and empties the list. */
struct scan_source {
    struct cooldown cooldown;
    size_t count;
    struct seen_port ports[];
};

/* A handshake the client started but has not finished. */
struct half_open {
    int64_t seen_at;
    struct ip_addr client;
    uint16_t client_port;
    bool answered;       /* the server sent SYN-ACK */
    uint32_t server_seq; /* sequence number of that SYN-ACK */
};

/* State for one server address and port, with room for config.flood_syns. */
struct flood_target {
    struct cooldown cooldown;
    size_t count;
    struct half_open pending[];
};

struct arp_binding {
    struct cooldown cooldown;
    bool known;
    uint8_t mac[MAC_LEN];
};

/* Captures can contain timestamps that go backwards, so compare the distance
 * in both directions. */
static int64_t time_distance(int64_t a, int64_t b)
{
    return a > b ? a - b : b - a;
}

static bool in_cooldown(const struct cooldown *cooldown, int64_t now,
                        int64_t length)
{
    return cooldown->alerted &&
           time_distance(now, cooldown->alerted_at) < length;
}

static void start_cooldown(struct cooldown *cooldown, int64_t now)
{
    cooldown->alerted = true;
    cooldown->alerted_at = now;
}

static void make_key(uint8_t key[TABLE_KEY_SIZE], const struct ip_addr *addr,
                     uint16_t port)
{
    key[0] = addr->version;
    memcpy(key + 1, addr->bytes, sizeof(addr->bytes));
    key[17] = (uint8_t)(port >> 8);
    key[18] = (uint8_t)(port & 0xFF);
}

bool detectors_init(struct detectors *detectors,
                    const struct detect_config *config)
{
    detectors->config = *config;
    detectors->scan_sources = table_create(
        config->table_size, sizeof(struct scan_source) +
                                config->scan_ports * sizeof(struct seen_port));
    detectors->flood_targets = table_create(
        config->table_size, sizeof(struct flood_target) +
                                config->flood_syns * sizeof(struct half_open));
    detectors->arp_bindings =
        table_create(config->table_size, sizeof(struct arp_binding));

    if (detectors->scan_sources == NULL || detectors->flood_targets == NULL ||
        detectors->arp_bindings == NULL) {
        detectors_free(detectors);
        return false;
    }
    return true;
}

void detectors_free(struct detectors *detectors)
{
    table_destroy(detectors->scan_sources);
    table_destroy(detectors->flood_targets);
    table_destroy(detectors->arp_bindings);
    memset(detectors, 0, sizeof(*detectors));
}

uint64_t detectors_evictions(const struct detectors *detectors)
{
    return table_evictions(detectors->scan_sources) +
           table_evictions(detectors->flood_targets) +
           table_evictions(detectors->arp_bindings);
}

/* Records a probe of port. Ports last seen outside the window are dropped on
 * the way. */
static void remember_port(struct scan_source *source, uint16_t port,
                          int64_t now, int64_t window)
{
    size_t kept = 0;
    for (size_t i = 0; i < source->count; i++) {
        struct seen_port item = source->ports[i];
        if (item.port != port && time_distance(now, item.seen_at) <= window)
            source->ports[kept++] = item;
    }
    source->ports[kept].port = port;
    source->ports[kept].seen_at = now;
    source->count = kept + 1;
}

bool check_port_scan(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert)
{
    /* In a normal connection every segment after the client's SYN has ACK or
     * RST set. A segment with neither is a SYN, FIN, NULL or Xmas probe. This
     * also ignores a server's SYN-ACKs to many client ports. */
    if (!packet->has_tcp || (packet->tcp_flags & (TCP_ACK | TCP_RST)) != 0)
        return false;

    const struct detect_config *config = &detectors->config;
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, &packet->src, 0);
    struct scan_source *source =
        table_find_or_add(detectors->scan_sources, key);

    if (in_cooldown(&source->cooldown, now, config->cooldown_us))
        return false;

    remember_port(source, packet->dst_port, now, config->scan_window_us);
    if (source->count < config->scan_ports)
        return false;

    *alert = (struct alert){
        .type = ALERT_PORT_SCAN,
        .time_us = now,
        .address = packet->src,
        .count = source->count,
        .window_us = config->scan_window_us,
    };
    source->count = 0;
    start_cooldown(&source->cooldown, now);
    return true;
}

static bool same_address(const struct ip_addr *a, const struct ip_addr *b)
{
    return a->version == b->version &&
           memcmp(a->bytes, b->bytes, sizeof(a->bytes)) == 0;
}

static struct half_open *find_half_open(struct flood_target *target,
                                        const struct ip_addr *client,
                                        uint16_t client_port)
{
    for (size_t i = 0; i < target->count; i++) {
        struct half_open *item = &target->pending[i];
        if (item->client_port == client_port &&
            same_address(&item->client, client))
            return item;
    }
    return NULL;
}

/* Step 1 of the handshake, client to server. Returns true on an alert. */
static bool handle_syn(struct detectors *detectors, const struct packet *packet,
                       int64_t now, struct alert *alert)
{
    const struct detect_config *config = &detectors->config;
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, &packet->dst, packet->dst_port);
    struct flood_target *target =
        table_find_or_add(detectors->flood_targets, key);

    if (in_cooldown(&target->cooldown, now, config->cooldown_us))
        return false;

    /* Drop old attempts, and this client's own one if this is a repeat SYN. */
    size_t kept = 0;
    for (size_t i = 0; i < target->count; i++) {
        struct half_open item = target->pending[i];
        bool repeat = item.client_port == packet->src_port &&
                      same_address(&item.client, &packet->src);
        if (!repeat &&
            time_distance(now, item.seen_at) <= config->flood_window_us)
            target->pending[kept++] = item;
    }
    target->pending[kept] = (struct half_open){
        .seen_at = now,
        .client = packet->src,
        .client_port = packet->src_port,
    };
    target->count = kept + 1;
    if (target->count < config->flood_syns)
        return false;

    *alert = (struct alert){
        .type = ALERT_SYN_FLOOD,
        .time_us = now,
        .address = packet->dst,
        .port = packet->dst_port,
        .count = target->count,
        .window_us = config->flood_window_us,
    };
    target->count = 0;
    start_cooldown(&target->cooldown, now);
    return true;
}

/* Step 2, server to client. The server is the source here. */
static void handle_syn_ack(struct detectors *detectors,
                           const struct packet *packet)
{
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, &packet->src, packet->src_port);
    struct flood_target *target = table_find(detectors->flood_targets, key);
    if (target == NULL)
        return;

    struct half_open *item =
        find_half_open(target, &packet->dst, packet->dst_port);
    if (item != NULL) {
        item->answered = true;
        item->server_seq = packet->tcp_seq;
    }
}

/* Step 3, client to server. The ACK must confirm the server's sequence number,
 * which a sender with a spoofed address never sees. Without that check a flood
 * could hide itself by sending a blind ACK after each SYN. */
static void handle_ack(struct detectors *detectors, const struct packet *packet)
{
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, &packet->dst, packet->dst_port);
    struct flood_target *target = table_find(detectors->flood_targets, key);
    if (target == NULL)
        return;

    struct half_open *item =
        find_half_open(target, &packet->src, packet->src_port);
    if (item != NULL && item->answered &&
        packet->tcp_ack == item->server_seq + 1) {
        /* Order does not matter, so fill the gap with the last item. */
        *item = target->pending[target->count - 1];
        target->count--;
    }
}

bool check_syn_flood(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert)
{
    if (!packet->has_tcp)
        return false;

    switch (packet->tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) {
    case TCP_SYN:
        return handle_syn(detectors, packet, now, alert);
    case TCP_SYN | TCP_ACK:
        handle_syn_ack(detectors, packet);
        return false;
    case TCP_ACK:
        handle_ack(detectors, packet);
        return false;
    default:
        return false;
    }
}

bool check_arp_spoof(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert)
{
    if (!packet->has_arp)
        return false;

    /* A host checking whether an address is free sends 0.0.0.0 as its own. */
    static const uint8_t unset[4] = {0};
    if (memcmp(packet->arp_sender_ip.bytes, unset, sizeof(unset)) == 0)
        return false;

    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, &packet->arp_sender_ip, 0);
    struct arp_binding *binding =
        table_find_or_add(detectors->arp_bindings, key);

    bool changed = binding->known && memcmp(binding->mac, packet->arp_sender_mac,
                                            MAC_LEN) != 0;
    bool raise = changed && !in_cooldown(&binding->cooldown, now,
                                         detectors->config.cooldown_us);
    if (raise) {
        *alert = (struct alert){
            .type = ALERT_ARP_SPOOF,
            .time_us = now,
            .address = packet->arp_sender_ip,
        };
        memcpy(alert->old_mac, binding->mac, MAC_LEN);
        memcpy(alert->new_mac, packet->arp_sender_mac, MAC_LEN);
        start_cooldown(&binding->cooldown, now);
    }

    binding->known = true;
    memcpy(binding->mac, packet->arp_sender_mac, MAC_LEN);
    return raise;
}
