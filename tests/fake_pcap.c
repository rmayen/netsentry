/*
 * Stands in for libpcap, so that the live capture path of netsentry can be
 * tested without root or a real interface. The interface name picks the case:
 *
 *   drops     one read timeout, then the end, with 7 dropped packets
 *   no-stats  the same, but the number of dropped packets is unavailable
 *   endless   DNS queries until the program stops reading
 */

#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "frames.h"

#define ENDLESS_LIMIT 10000

struct pcap {
    const char *name;
    int reads;
    struct pcap_pkthdr header;
};

pcap_t *pcap_open_live(const char *name, int snaplen, int promisc, int timeout,
                       char *error)
{
    (void)snaplen;
    (void)promisc;
    (void)timeout;
    (void)error;
    pcap_t *capture = calloc(1, sizeof(*capture));
    if (capture != NULL)
        capture->name = name;
    return capture;
}

pcap_t *pcap_open_offline(const char *name, char *error)
{
    (void)name;
    snprintf(error, PCAP_ERRBUF_SIZE, "files are not supported");
    return NULL;
}

int pcap_datalink(pcap_t *capture)
{
    (void)capture;
    return DLT_EN10MB;
}

int pcap_next_ex(pcap_t *capture, struct pcap_pkthdr **header,
                 const u_char **data)
{
    capture->reads++;
    if (strcmp(capture->name, "endless") != 0)
        return capture->reads == 1 ? 0 : PCAP_ERROR_BREAK;

    if (capture->reads > ENDLESS_LIMIT) {
        fputs("fake_pcap: the program did not stop reading\n", stderr);
        exit(99);
    }
    capture->header.caplen = sizeof(frame_dns4);
    capture->header.len = sizeof(frame_dns4);
    *header = &capture->header;
    *data = frame_dns4;
    return 1;
}

int pcap_stats(pcap_t *capture, struct pcap_stat *stats)
{
    if (strcmp(capture->name, "no-stats") == 0)
        return PCAP_ERROR;
    memset(stats, 0, sizeof(*stats));
    stats->ps_drop = 7;
    return 0;
}

char *pcap_geterr(pcap_t *capture)
{
    (void)capture;
    static char text[] = "fake error";
    return text;
}

void pcap_breakloop(pcap_t *capture)
{
    (void)capture;
}

void pcap_close(pcap_t *capture)
{
    free(capture);
}
