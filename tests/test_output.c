#include "output.h"

#include <stdlib.h>
#include <string.h>

#include "check.h"

/* Moves what was printed to file into text. */
static void read_back(FILE *file, char *text, size_t size)
{
    rewind(file);
    size_t len = fread(text, 1, size - 1, file);
    text[len] = '\0';
    fclose(file);
}

static FILE *open_temporary(void)
{
    FILE *file = tmpfile();
    if (file == NULL)
        abort();
    return file;
}

static bool summary_contains(const struct summary *summary, bool json,
                             const char *expected)
{
    char text[1024];
    FILE *file = open_temporary();
    print_summary(file, json, summary);
    read_back(file, text, sizeof(text));
    return strstr(text, expected) != NULL;
}

static void test_dropped_packets(void)
{
    struct summary file = {.live = false};
    CHECK(!summary_contains(&file, false, "dropped"));
    CHECK(summary_contains(&file, true, ",\"dropped\":null,"));

    struct summary unknown = {.live = true, .dropped = 7};
    CHECK(summary_contains(&unknown, false, "dropped by libpcap: unknown\n"));
    CHECK(summary_contains(&unknown, true, ",\"dropped\":null,"));

    struct summary known = {.live = true, .dropped_known = true, .dropped = 7};
    CHECK(summary_contains(&known, false, "dropped by libpcap: 7\n"));
    CHECK(summary_contains(&known, true, ",\"dropped\":7,"));
}

static bool alert_is(const struct alert *alert, bool json, const char *expected)
{
    char text[1024];
    FILE *file = open_temporary();
    print_alert(file, json, alert);
    read_back(file, text, sizeof(text));
    return strcmp(text, expected) == 0;
}

static const struct ip_addr address = {.version = 4, .bytes = {192, 0, 2, 1}};

static void test_alert_text(void)
{
    struct alert scan = {.type = ALERT_PORT_SCAN,
                         .address = address,
                         .count = 20,
                         .window_us = 10 * USEC_PER_SEC};
    CHECK(alert_is(&scan, false,
                   "1970-01-01T00:00:00.000000Z ALERT port_scan "
                   "source=192.0.2.1 probed 20 ports within 10s\n"));

    struct alert flood = {.type = ALERT_SYN_FLOOD,
                          .time_us = packet_time(INT64_MAX, 999999),
                          .address = address,
                          .port = 65535,
                          .count = 100,
                          .window_us = 10 * USEC_PER_SEC};
    CHECK(alert_is(&flood, false,
                   "9999-12-31T23:59:59.999999Z ALERT syn_flood "
                   "target=192.0.2.1 port=65535 has 100 unfinished handshakes "
                   "within 10s\n"));
}

static void test_dns_text(void)
{
    struct packet packet = {.src = address,
                            .dns = {.name = "example.com", .type = 28}};
    char text[1024];
    FILE *file = open_temporary();
    print_dns_query(file, false, &packet, 1);
    read_back(file, text, sizeof(text));
    CHECK(strcmp(text, "1970-01-01T00:00:00.000001Z dns_query source=192.0.2.1 "
                       "name=example.com qtype=28\n") == 0);
}

int main(void)
{
    test_dropped_packets();
    test_alert_text();
    test_dns_text();
    return check_result();
}
