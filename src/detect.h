#ifndef NETSENTRY_DETECT_H
#define NETSENTRY_DETECT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "packet.h"
#include "table.h"

/* All times are packet timestamps in microseconds since 1970. */
#define USEC_PER_SEC INT64_C(1000000)

/* Joins the two parts of a timestamp. They come from the capture file and can
 * hold any value, so they are clamped to keep later arithmetic and date
 * formatting in range. */
int64_t packet_time(int64_t seconds, int64_t micros);

struct detect_config {
    size_t scan_ports;       /* distinct ports that count as a scan */
    int64_t scan_window_us;
    size_t flood_syns;       /* half-open handshakes that count as a flood */
    int64_t flood_window_us;
    int64_t cooldown_us;     /* silence after an alert about the same address */
    size_t table_size;       /* entries in each detector's table */
};

enum alert_type { ALERT_PORT_SCAN, ALERT_SYN_FLOOD, ALERT_ARP_SPOOF };

struct alert {
    enum alert_type type;
    int64_t time_us;
    struct ip_addr address;   /* the scanner, the flooded host, or the IP whose
                                 MAC address changed */
    uint16_t port;            /* SYN flood only */
    size_t count;             /* ports or half-open handshakes */
    int64_t window_us;
    uint8_t old_mac[MAC_LEN]; /* ARP spoofing only */
    uint8_t new_mac[MAC_LEN];
};

struct detectors {
    struct detect_config config;
    struct table *scan_sources;
    struct table *flood_targets;
    struct table *arp_bindings;
};

/* Returns false if memory could not be allocated. */
bool detectors_init(struct detectors *detectors,
                    const struct detect_config *config);
void detectors_free(struct detectors *detectors);
uint64_t detectors_evictions(const struct detectors *detectors);

/* Each check looks at one packet, updates its own state, and returns true with
 * *alert filled in if this packet crossed the threshold. */
bool check_port_scan(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert);
bool check_syn_flood(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert);
bool check_arp_spoof(struct detectors *detectors, const struct packet *packet,
                     int64_t now, struct alert *alert);

#endif
