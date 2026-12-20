#ifndef NETSENTRY_OUTPUT_H
#define NETSENTRY_OUTPUT_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "detect.h"
#include "packet.h"

struct summary {
    uint64_t packets;
    uint64_t tcp;
    uint64_t udp;
    uint64_t arp;
    uint64_t dns_queries;
    uint64_t fragments;
    uint64_t truncated;
    uint64_t malformed;
    uint64_t unsupported;
    uint64_t alerts;
    uint64_t evictions;

    /* Packets libpcap lost because we read too slowly. Only a live capture can
     * tell, and not on every system. */
    bool live;
    bool dropped_known;
    uint64_t dropped;
};

void print_alert(FILE *out, bool json, const struct alert *alert);
void print_dns_query(FILE *out, bool json, const struct packet *packet,
                     int64_t time_us);
void print_summary(FILE *out, bool json, const struct summary *summary);

#endif
