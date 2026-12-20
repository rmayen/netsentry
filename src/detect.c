#include "detect.h"

#include <string.h>

#define MAX_TIME_SECONDS INT64_C(253402300799) /* end of the year 9999 */

/* How far past the SYN-ACK a client's ACK may be and still finish the
 * handshake. This allows for a few ACKs missing from the capture, while a blind
 * guess still has only 1 chance in 65536. */
#define MAX_ACK_AHEAD 65535

/* When this key last raised an alert. */
struct cooldown {
    bool alerted;
    int64_t alerted_at;
};

/* A handshake the client started but has not finished. */
struct handshake {
    int64_t seen_at;
    uint32_t client_seq; /* sequence number of the SYN */
    uint32_t server_seq; /* sequence number of the SYN-ACK */
    uint16_t client_port;
    uint16_t server_port;
    struct ip_addr peer; /* the side that is not in the table key */
    bool answered;       /* the server sent SYN-ACK */
    bool shared;         /* port scan only: several attempts used this port */
};

/*
 * The unfinished handshakes of one table key. For the port scan detector the key
 * is the client and there is one item per server port. For the SYN flood
 * detector the key is the server address and port and there is one item per
 * client address and port. There is room for as many items as the threshold,
 * because reaching it raises the alert and empties the list.
 */
struct attempts {
    struct cooldown cooldown;
    size_t count;
    struct handshake items[];
};

/*
 * The MAC addresses reported for one IP address since its cooldown began. The
 * last one is what the user was told most recently. A MAC already listed is not
 * reported again before the cooldown ends, and a new one is, until the list is
 * full. That allows 3 alerts per address in one cooldown.
 */
#define ARP_LISTED_MACS 4
struct arp_binding {
    struct cooldown cooldown;
    size_t count;
    uint8_t macs[ARP_LISTED_MACS][MAC_LEN];
};

int64_t packet_time(int64_t seconds, int64_t micros)
{
    if (seconds < 0)
        seconds = 0;
    if (seconds > MAX_TIME_SECONDS)
        seconds = MAX_TIME_SECONDS;
    if (micros < 0 || micros >= USEC_PER_SEC)
        micros = 0;
    return seconds * USEC_PER_SEC + micros;
}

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
        config->table_size, sizeof(struct attempts) +
                                config->scan_ports * sizeof(struct handshake));
    detectors->flood_targets = table_create(
        config->table_size, sizeof(struct attempts) +
                                config->flood_syns * sizeof(struct handshake));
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

static bool same_address(const struct ip_addr *a, const struct ip_addr *b)
{
    return a->version == b->version &&
           memcmp(a->bytes, b->bytes, sizeof(a->bytes)) == 0;
}

static struct handshake new_handshake(const struct ip_addr *peer,
                                      const struct packet *syn, int64_t now)
{
    return (struct handshake){
        .seen_at = now,
        .peer = *peer,
        .client_port = syn->src_port,
        .server_port = syn->dst_port,
        .client_seq = syn->tcp_seq,
    };
}

/* Returns NULL if nothing is known about this address and port. */
static struct attempts *find_attempts(struct table *table,
                                      const struct ip_addr *addr, uint16_t port)
{
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, addr, port);
    return table_find(table, key);
}

static struct handshake *find_handshake(struct attempts *attempts,
                                        const struct ip_addr *peer,
                                        uint16_t client_port,
                                        uint16_t server_port)
{
    if (attempts == NULL)
        return NULL;
    for (size_t i = 0; i < attempts->count; i++) {
        struct handshake *item = &attempts->items[i];
        if (item->client_port == client_port &&
            item->server_port == server_port && same_address(&item->peer, peer))
            return item;
    }
    return NULL;
}

/* Order does not matter, so the last item fills the gap. */
static void remove_handshake(struct attempts *attempts, struct handshake *item)
{
    *item = attempts->items[attempts->count - 1];
    attempts->count--;
}

/* Step 2, server to client. */
static void note_syn_ack(struct attempts *attempts, const struct ip_addr *peer,
                         const struct packet *packet)
{
    struct handshake *item =
        find_handshake(attempts, peer, packet->dst_port, packet->src_port);
    if (item != NULL) {
        item->answered = true;
        item->server_seq = packet->tcp_seq;
    }
}

/* Step 3, client to server. The ACK must confirm the server's sequence number,
 * which a sender with a spoofed address does not see. Without that check a flood
 * could hide itself by sending a blind ACK after each SYN. It still can if the
 * sender's own forged SYN-ACK also reaches the capture point. */
static void note_ack(struct attempts *attempts, const struct ip_addr *peer,
                     const struct packet *packet)
{
    struct handshake *item =
        find_handshake(attempts, peer, packet->src_port, packet->dst_port);
    if (item == NULL || !item->answered || item->shared)
        return;

    /* Unsigned, so this also works when sequence numbers wrap around. */
    uint32_t ahead = packet->tcp_ack - (item->server_seq + 1);
    if (ahead <= MAX_ACK_AHEAD)
        remove_handshake(attempts, item);
}

/*
 * Records a probe, and drops those outside the window on the way.
 *
 * A port is forgotten once its handshake finishes, but only if that was the one
 * attempt on the port. Otherwise a scanner could erase each probe by connecting
 * to the same port of a server that cooperates.
 */
static void remember_probe(struct attempts *attempts,
                           const struct packet *packet, int64_t now,
                           int64_t window)
{
    struct handshake current = new_handshake(&packet->dst, packet, now);
    size_t kept = 0;
    for (size_t i = 0; i < attempts->count; i++) {
        struct handshake item = attempts->items[i];
        if (time_distance(now, item.seen_at) > window)
            continue;
        if (item.server_port != current.server_port) {
            attempts->items[kept++] = item;
            continue;
        }
        bool repeat = item.client_port == current.client_port &&
                      item.client_seq == current.client_seq &&
                      same_address(&item.peer, &current.peer);
        current = item;
        current.seen_at = now;
        current.shared = item.shared || !repeat;
    }
    attempts->items[kept] = current;
    attempts->count = kept + 1;
}

static bool handle_probe(struct detectors *detectors,
                         const struct packet *packet, int64_t now,
                         struct alert *alert)
{
    const struct detect_config *config = &detectors->config;
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, &packet->src, 0);
    struct attempts *attempts = table_find_or_add(detectors->scan_sources, key);

    if (in_cooldown(&attempts->cooldown, now, config->cooldown_us))
        return false;

    remember_probe(attempts, packet, now, config->scan_window_us);
    if (attempts->count < config->scan_ports)
        return false;

    *alert = (struct alert){
        .type = ALERT_PORT_SCAN,
        .time_us = now,
        .address = packet->src,
        .count = attempts->count,
        .window_us = config->scan_window_us,
    };
    attempts->count = 0;
    start_cooldown(&attempts->cooldown, now);
    return true;
}

bool check_port_scan(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert)
{
    if (!packet->has_tcp)
        return false;

    struct table *sources = detectors->scan_sources;
    switch (packet->tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) {
    case TCP_SYN:
    case 0:
        /* In a normal connection every segment after the client's SYN has ACK
         * or RST set. One with none of the three is a FIN, NULL or Xmas
         * probe. */
        return handle_probe(detectors, packet, now, alert);
    case TCP_SYN | TCP_ACK:
        note_syn_ack(find_attempts(sources, &packet->dst, 0), &packet->src,
                     packet);
        return false;
    case TCP_ACK:
        note_ack(find_attempts(sources, &packet->src, 0), &packet->dst, packet);
        return false;
    default:
        return false;
    }
}

/* A reset frees the server's slot, so the attempt no longer counts. Its numbers
 * must fit the handshake, or anyone could erase attempts with blind resets. */
static void handle_reset(struct table *targets, const struct packet *packet)
{
    /* From the server: it refuses the SYN, or gives up after its SYN-ACK. */
    struct attempts *attempts =
        find_attempts(targets, &packet->src, packet->src_port);
    struct handshake *item = find_handshake(
        attempts, &packet->dst, packet->dst_port, packet->src_port);
    if (item != NULL) {
        bool refused = (packet->tcp_flags & TCP_ACK) != 0 &&
                       packet->tcp_ack == item->client_seq + 1;
        bool gave_up =
            item->answered && packet->tcp_seq == item->server_seq + 1;
        if (refused || gave_up)
            remove_handshake(attempts, item);
        return;
    }

    /* From the client, which only has something to reset after a SYN-ACK. */
    attempts = find_attempts(targets, &packet->dst, packet->dst_port);
    item = find_handshake(attempts, &packet->src, packet->src_port,
                          packet->dst_port);
    if (item != NULL && item->answered &&
        packet->tcp_seq == item->client_seq + 1)
        remove_handshake(attempts, item);
}

/* Step 1, client to server. Returns true on an alert. */
static bool handle_syn(struct detectors *detectors, const struct packet *packet,
                       int64_t now, struct alert *alert)
{
    const struct detect_config *config = &detectors->config;
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, &packet->dst, packet->dst_port);
    struct attempts *attempts =
        table_find_or_add(detectors->flood_targets, key);

    if (in_cooldown(&attempts->cooldown, now, config->cooldown_us))
        return false;

    /* Drop old attempts. A repeat of the same SYN replaces the first one but
     * keeps what is known about the server's answer. */
    struct handshake current = new_handshake(&packet->src, packet, now);
    size_t kept = 0;
    for (size_t i = 0; i < attempts->count; i++) {
        struct handshake item = attempts->items[i];
        if (item.client_port == current.client_port &&
            same_address(&item.peer, &current.peer)) {
            if (item.client_seq == current.client_seq) {
                current.answered = item.answered;
                current.server_seq = item.server_seq;
            }
        } else if (time_distance(now, item.seen_at) <=
                   config->flood_window_us) {
            attempts->items[kept++] = item;
        }
    }
    attempts->items[kept] = current;
    attempts->count = kept + 1;
    if (attempts->count < config->flood_syns)
        return false;

    *alert = (struct alert){
        .type = ALERT_SYN_FLOOD,
        .time_us = now,
        .address = packet->dst,
        .port = packet->dst_port,
        .count = attempts->count,
        .window_us = config->flood_window_us,
    };
    attempts->count = 0;
    start_cooldown(&attempts->cooldown, now);
    return true;
}

bool check_syn_flood(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert)
{
    if (!packet->has_tcp)
        return false;

    struct table *targets = detectors->flood_targets;
    switch (packet->tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) {
    case TCP_SYN:
        return handle_syn(detectors, packet, now, alert);
    case TCP_SYN | TCP_ACK:
        note_syn_ack(find_attempts(targets, &packet->src, packet->src_port),
                     &packet->dst, packet);
        return false;
    case TCP_ACK:
        note_ack(find_attempts(targets, &packet->dst, packet->dst_port),
                 &packet->src, packet);
        return false;
    case TCP_RST:
    case TCP_RST | TCP_ACK:
        handle_reset(targets, packet);
        return false;
    default:
        return false;
    }
}

static bool mac_is_listed(const struct arp_binding *binding,
                          const uint8_t mac[MAC_LEN])
{
    for (size_t i = 0; i < binding->count; i++)
        if (memcmp(binding->macs[i], mac, MAC_LEN) == 0)
            return true;
    return false;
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

    const uint8_t *mac = packet->arp_sender_mac;
    if (binding->count == 0) {
        memcpy(binding->macs[0], mac, MAC_LEN);
        binding->count = 1;
        return false;
    }

    uint8_t last[MAC_LEN];
    memcpy(last, binding->macs[binding->count - 1], MAC_LEN);
    if (in_cooldown(&binding->cooldown, now, detectors->config.cooldown_us)) {
        if (binding->count == ARP_LISTED_MACS || mac_is_listed(binding, mac))
            return false;
    } else {
        if (memcmp(last, mac, MAC_LEN) == 0)
            return false;
        /* Start a new list and a new cooldown. */
        memcpy(binding->macs[0], last, MAC_LEN);
        binding->count = 1;
        start_cooldown(&binding->cooldown, now);
    }
    memcpy(binding->macs[binding->count++], mac, MAC_LEN);

    *alert = (struct alert){
        .type = ALERT_ARP_SPOOF,
        .time_us = now,
        .address = packet->arp_sender_ip,
    };
    memcpy(alert->old_mac, last, MAC_LEN);
    memcpy(alert->new_mac, mac, MAC_LEN);
    return true;
}
