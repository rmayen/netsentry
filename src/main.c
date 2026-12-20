#include <pcap/pcap.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "detect.h"
#include "options.h"
#include "output.h"
#include "packet.h"

enum {
    EXIT_NO_ALERTS = 0,
    EXIT_ALERTS = 1,
    EXIT_USAGE = 2,
    EXIT_CAPTURE = 3,
};

#define SNAPSHOT_LEN 65535
#define READ_TIMEOUT_MS 1000
#define MAX_TIME_SECONDS INT64_C(253402300799) /* end of the year 9999 */

/* Used only by the signal handler. */
static pcap_t *live_capture;

static void stop_capture(int signal_number)
{
    (void)signal_number;
    pcap_breakloop(live_capture);
}

/* Timestamps come from the file, so they can hold any value. Clamping them
 * keeps later arithmetic and date formatting in range. */
static int64_t packet_time(const struct pcap_pkthdr *header)
{
    int64_t seconds = (int64_t)header->ts.tv_sec;
    int64_t micros = (int64_t)header->ts.tv_usec;

    if (seconds < 0)
        seconds = 0;
    if (seconds > MAX_TIME_SECONDS)
        seconds = MAX_TIME_SECONDS;
    if (micros < 0 || micros >= USEC_PER_SEC)
        micros = 0;
    return seconds * USEC_PER_SEC + micros;
}

static pcap_t *open_capture(const struct options *options)
{
    char error[PCAP_ERRBUF_SIZE] = "";
    pcap_t *capture =
        options->file != NULL
            ? pcap_open_offline(options->file, error)
            : pcap_open_live(options->interface, SNAPSHOT_LEN, 1,
                             READ_TIMEOUT_MS, error);
    if (capture == NULL) {
        fprintf(stderr, "netsentry: %s\n", error);
        return NULL;
    }
    if (pcap_datalink(capture) != DLT_EN10MB) {
        fputs("netsentry: only Ethernet captures are supported\n", stderr);
        pcap_close(capture);
        return NULL;
    }
    return capture;
}

static void count_packet(struct summary *summary, const struct packet *packet,
                         enum parse_status status)
{
    summary->packets++;
    summary->tcp += packet->has_tcp;
    summary->udp += packet->has_udp;
    summary->arp += packet->has_arp;
    summary->dns_queries += packet->has_dns;
    summary->fragments += packet->is_fragment;
    summary->truncated += status == PARSE_TRUNCATED;
    summary->malformed += status == PARSE_MALFORMED;
    summary->unsupported += status == PARSE_UNSUPPORTED;
}

static void report(const struct options *options, struct summary *summary,
                   const struct alert *alert)
{
    summary->alerts++;
    print_alert(stdout, options->json, alert);
}

static void process_packet(const struct options *options,
                           struct detectors *detectors, struct summary *summary,
                           const struct pcap_pkthdr *header,
                           const uint8_t *data)
{
    struct packet packet;
    struct alert alert;
    int64_t now = packet_time(header);

    enum parse_status status = parse_packet(data, header->caplen, &packet);
    count_packet(summary, &packet, status);

    if (packet.has_dns && options->show_dns)
        print_dns_query(stdout, options->json, &packet, now);
    if (check_port_scan(detectors, &packet, now, &alert))
        report(options, summary, &alert);
    if (check_syn_flood(detectors, &packet, now, &alert))
        report(options, summary, &alert);
    if (check_arp_spoof(detectors, &packet, now, &alert))
        report(options, summary, &alert);
}

static void count_dropped(pcap_t *capture, struct summary *summary)
{
    struct pcap_stat stats;
    summary->live = true;
    if (pcap_stats(capture, &stats) == 0) {
        summary->dropped_known = true;
        summary->dropped = stats.ps_drop;
    }
}

/* Returns status, or EXIT_CAPTURE if some output was lost. */
static int finish_output(int status)
{
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fputs("netsentry: could not write the output\n", stderr);
        return EXIT_CAPTURE;
    }
    return status;
}

static int run(pcap_t *capture, const struct options *options,
               struct detectors *detectors)
{
    struct summary summary = {0};
    struct pcap_pkthdr *header;
    const u_char *data;
    int result;

    /* 1 is a packet and 0 a live capture timeout. PCAP_ERROR_BREAK means the
     * end of the file or an interrupt; other negative values are errors. */
    while ((result = pcap_next_ex(capture, &header, &data)) >= 0) {
        if (result == 1)
            process_packet(options, detectors, &summary, header, data);
        if (ferror(stdout))
            break; /* nobody can see the alerts, so do not keep capturing */
    }

    if (options->interface != NULL)
        count_dropped(capture, &summary);
    summary.evictions = detectors_evictions(detectors);
    print_summary(stdout, options->json, &summary);

    if (result < 0 && result != PCAP_ERROR_BREAK) {
        fprintf(stderr, "netsentry: %s\n", pcap_geterr(capture));
        return EXIT_CAPTURE;
    }
    return finish_output(summary.alerts > 0 ? EXIT_ALERTS : EXIT_NO_ALERTS);
}

int main(int argc, char **argv)
{
    /* Make a write to a closed pipe return an error instead of killing us. */
    signal(SIGPIPE, SIG_IGN);

    struct options options;
    switch (parse_options(argc, argv, &options)) {
    case OPTIONS_OK:
        break;
    case OPTIONS_HELP:
        print_usage(stdout);
        return finish_output(EXIT_NO_ALERTS);
    case OPTIONS_ERROR:
        fputs("try: netsentry --help\n", stderr);
        return EXIT_USAGE;
    }

    pcap_t *capture = open_capture(&options);
    if (capture == NULL)
        return EXIT_CAPTURE;

    struct detectors detectors;
    if (!detectors_init(&detectors, &options.detect)) {
        fputs("netsentry: not enough memory for the state tables\n", stderr);
        pcap_close(capture);
        return EXIT_CAPTURE;
    }

    if (options.interface != NULL) {
        /* Show alerts at once, and print the summary on Ctrl-C. */
        setvbuf(stdout, NULL, _IOLBF, 0);
        live_capture = capture;
        struct sigaction action = {.sa_handler = stop_capture};
        sigemptyset(&action.sa_mask);
        sigaction(SIGINT, &action, NULL);
        sigaction(SIGTERM, &action, NULL);
    }

    int status = run(capture, &options, &detectors);

    if (options.interface != NULL) {
        signal(SIGINT, SIG_IGN); /* the handler must not see a closed capture */
        signal(SIGTERM, SIG_IGN);
    }
    detectors_free(&detectors);
    pcap_close(capture);
    return status;
}
