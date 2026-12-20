#include "options.h"

#include <errno.h>
#include <getopt.h>
#include <stdlib.h>

/* The limits keep the state tables to a size that can be allocated. */
#define MAX_THRESHOLD 1000
#define MAX_SECONDS 86400
#define MAX_TABLE_SIZE 16384

void print_usage(FILE *out)
{
    fputs("usage: netsentry (-r FILE | -i INTERFACE) [options]\n"
          "\n"
          "  -r FILE            read packets from a pcap file\n"
          "  -i INTERFACE       capture live (usually needs root)\n"
          "  --json             print one JSON object per line\n"
          "  --dns              also print each DNS query\n"
          "  --scan-ports N     distinct ports that count as a scan (20)\n"
          "  --scan-window S    seconds in which they must be seen (10)\n"
          "  --flood-syns N     unfinished handshakes that count as a flood (100)\n"
          "  --flood-window S   seconds in which they must be seen (10)\n"
          "  --cooldown S       seconds before repeating an alert (60)\n"
          "  --table-size N     addresses tracked by each detector (4096)\n"
          "  -h, --help         show this help\n"
          "\n"
          "exit status: 0 no alerts, 1 alerts raised, 2 bad usage,\n"
          "             3 the capture or the output failed, or out of memory\n"
          "\n"
          "The highest thresholds with the largest table can use 1.3 GB.\n",
          out);
}

static bool parse_number(const char *name, const char *text, long min, long max,
                         long *out)
{
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (end == text || *end != '\0' || errno != 0 || value < min ||
        value > max) {
        fprintf(stderr, "netsentry: --%s must be a number from %ld to %ld\n",
                name, min, max);
        return false;
    }
    *out = value;
    return true;
}

enum options_result parse_options(int argc, char **argv,
                                  struct options *options)
{
    enum {
        OPT_JSON = 256, /* above any single-character option */
        OPT_DNS,
        OPT_SCAN_PORTS,
        OPT_SCAN_WINDOW,
        OPT_FLOOD_SYNS,
        OPT_FLOOD_WINDOW,
        OPT_COOLDOWN,
        OPT_TABLE_SIZE,
    };
    static const struct option long_options[] = {
        {"json", no_argument, NULL, OPT_JSON},
        {"dns", no_argument, NULL, OPT_DNS},
        {"scan-ports", required_argument, NULL, OPT_SCAN_PORTS},
        {"scan-window", required_argument, NULL, OPT_SCAN_WINDOW},
        {"flood-syns", required_argument, NULL, OPT_FLOOD_SYNS},
        {"flood-window", required_argument, NULL, OPT_FLOOD_WINDOW},
        {"cooldown", required_argument, NULL, OPT_COOLDOWN},
        {"table-size", required_argument, NULL, OPT_TABLE_SIZE},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };

    long scan_ports = 20, scan_window = 10;
    long flood_syns = 100, flood_window = 10;
    long cooldown = 60, table_size = 4096;
    *options = (struct options){0};

    int opt;
    while ((opt = getopt_long(argc, argv, "r:i:h", long_options, NULL)) != -1) {
        bool ok = true;
        switch (opt) {
        case 'r':
            options->file = optarg;
            break;
        case 'i':
            options->interface = optarg;
            break;
        case 'h':
            return OPTIONS_HELP;
        case OPT_JSON:
            options->json = true;
            break;
        case OPT_DNS:
            options->show_dns = true;
            break;
        case OPT_SCAN_PORTS:
            ok = parse_number("scan-ports", optarg, 2, MAX_THRESHOLD,
                              &scan_ports);
            break;
        case OPT_SCAN_WINDOW:
            ok = parse_number("scan-window", optarg, 1, MAX_SECONDS,
                              &scan_window);
            break;
        case OPT_FLOOD_SYNS:
            ok = parse_number("flood-syns", optarg, 2, MAX_THRESHOLD,
                              &flood_syns);
            break;
        case OPT_FLOOD_WINDOW:
            ok = parse_number("flood-window", optarg, 1, MAX_SECONDS,
                              &flood_window);
            break;
        case OPT_COOLDOWN:
            ok = parse_number("cooldown", optarg, 0, MAX_SECONDS, &cooldown);
            break;
        case OPT_TABLE_SIZE:
            ok = parse_number("table-size", optarg, 1, MAX_TABLE_SIZE,
                              &table_size);
            break;
        default:
            ok = false; /* getopt_long already printed the reason */
            break;
        }
        if (!ok)
            return OPTIONS_ERROR;
    }

    if (optind < argc) {
        fprintf(stderr, "netsentry: unexpected argument: %s\n", argv[optind]);
        return OPTIONS_ERROR;
    }
    if ((options->file == NULL) == (options->interface == NULL)) {
        fputs("netsentry: give either -r FILE or -i INTERFACE\n", stderr);
        return OPTIONS_ERROR;
    }

    options->detect = (struct detect_config){
        .scan_ports = (size_t)scan_ports,
        .scan_window_us = scan_window * USEC_PER_SEC,
        .flood_syns = (size_t)flood_syns,
        .flood_window_us = flood_window * USEC_PER_SEC,
        .cooldown_us = cooldown * USEC_PER_SEC,
        .table_size = (size_t)table_size,
    };
    return OPTIONS_OK;
}
