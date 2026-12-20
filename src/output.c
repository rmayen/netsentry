#include "output.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define TIME_TEXT_SIZE 64
#define MAC_TEXT_SIZE 18

static void format_time(char text[TIME_TEXT_SIZE], int64_t time_us)
{
    time_t seconds = (time_t)(time_us / USEC_PER_SEC);
    int micros = (int)(time_us % USEC_PER_SEC);
    struct tm tm = {0};
    char date[32] = "";

    gmtime_r(&seconds, &tm);
    strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S", &tm);
    snprintf(text, TIME_TEXT_SIZE, "%s.%06dZ", date, micros);
}

static void format_address(char text[INET6_ADDRSTRLEN],
                           const struct ip_addr *addr)
{
    int family = addr->version == 4 ? AF_INET : AF_INET6;
    if (inet_ntop(family, addr->bytes, text, INET6_ADDRSTRLEN) == NULL)
        snprintf(text, INET6_ADDRSTRLEN, "?");
}

static void format_mac(char text[MAC_TEXT_SIZE], const uint8_t mac[MAC_LEN])
{
    snprintf(text, MAC_TEXT_SIZE, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0],
             mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* text must be printable ASCII, which the DNS parser guarantees for names, so
 * only these two characters need escaping. */
static void print_json_string(FILE *out, const char *text)
{
    putc('"', out);
    for (; *text != '\0'; text++) {
        if (*text == '"' || *text == '\\')
            putc('\\', out);
        putc(*text, out);
    }
    putc('"', out);
}

static void print_alert_text(FILE *out, const struct alert *alert,
                             const char *time, const char *address,
                             const char *old_mac, const char *new_mac)
{
    int64_t window = alert->window_us / USEC_PER_SEC;

    switch (alert->type) {
    case ALERT_PORT_SCAN:
        fprintf(out,
                "%s ALERT port_scan source=%s probed %zu ports within %" PRId64
                "s\n",
                time, address, alert->count, window);
        break;
    case ALERT_SYN_FLOOD:
        fprintf(out,
                "%s ALERT syn_flood target=%s port=%u has %zu unfinished "
                "handshakes within %" PRId64 "s\n",
                time, address, (unsigned)alert->port, alert->count, window);
        break;
    case ALERT_ARP_SPOOF:
        fprintf(out, "%s ALERT arp_spoof ip=%s changed from %s to %s\n", time,
                address, old_mac, new_mac);
        break;
    }
}

static void print_alert_json(FILE *out, const struct alert *alert,
                             const char *time, const char *address,
                             const char *old_mac, const char *new_mac)
{
    int64_t window = alert->window_us / USEC_PER_SEC;

    switch (alert->type) {
    case ALERT_PORT_SCAN:
        fprintf(out,
                "{\"type\":\"port_scan\",\"time\":\"%s\",\"source\":\"%s\","
                "\"ports\":%zu,\"window_seconds\":%" PRId64 "}\n",
                time, address, alert->count, window);
        break;
    case ALERT_SYN_FLOOD:
        fprintf(out,
                "{\"type\":\"syn_flood\",\"time\":\"%s\",\"target\":\"%s\","
                "\"port\":%u,\"unfinished_handshakes\":%zu,"
                "\"window_seconds\":%" PRId64 "}\n",
                time, address, (unsigned)alert->port, alert->count, window);
        break;
    case ALERT_ARP_SPOOF:
        fprintf(out,
                "{\"type\":\"arp_spoof\",\"time\":\"%s\",\"ip\":\"%s\","
                "\"old_mac\":\"%s\",\"new_mac\":\"%s\"}\n",
                time, address, old_mac, new_mac);
        break;
    }
}

void print_alert(FILE *out, bool json, const struct alert *alert)
{
    char time[TIME_TEXT_SIZE];
    char address[INET6_ADDRSTRLEN];
    char old_mac[MAC_TEXT_SIZE];
    char new_mac[MAC_TEXT_SIZE];

    format_time(time, alert->time_us);
    format_address(address, &alert->address);
    format_mac(old_mac, alert->old_mac);
    format_mac(new_mac, alert->new_mac);

    if (json)
        print_alert_json(out, alert, time, address, old_mac, new_mac);
    else
        print_alert_text(out, alert, time, address, old_mac, new_mac);
}

void print_dns_query(FILE *out, bool json, const struct packet *packet,
                     int64_t time_us)
{
    char time[TIME_TEXT_SIZE];
    char address[INET6_ADDRSTRLEN];
    format_time(time, time_us);
    format_address(address, &packet->src);

    if (json) {
        fprintf(out,
                "{\"type\":\"dns_query\",\"time\":\"%s\",\"source\":\"%s\","
                "\"name\":",
                time, address);
        print_json_string(out, packet->dns.name);
        fprintf(out, ",\"qtype\":%u}\n", (unsigned)packet->dns.type);
    } else {
        fprintf(out, "%s dns_query source=%s name=%s qtype=%u\n", time, address,
                packet->dns.name, (unsigned)packet->dns.type);
    }
}

void print_summary(FILE *out, bool json, const struct summary *s)
{
    char dropped[32];
    if (s->dropped_known)
        snprintf(dropped, sizeof(dropped), "%" PRIu64, s->dropped);
    else
        snprintf(dropped, sizeof(dropped), "%s", json ? "null" : "unknown");

    if (json) {
        fprintf(out,
                "{\"type\":\"summary\",\"packets\":%" PRIu64
                ",\"tcp\":%" PRIu64 ",\"udp\":%" PRIu64 ",\"arp\":%" PRIu64
                ",\"dns_queries\":%" PRIu64 ",\"fragments\":%" PRIu64
                ",\"truncated\":%" PRIu64 ",\"malformed\":%" PRIu64
                ",\"unsupported\":%" PRIu64
                ",\"dropped\":%s,\"alerts\":%" PRIu64
                ",\"evictions\":%" PRIu64 "}\n",
                s->packets, s->tcp, s->udp, s->arp, s->dns_queries,
                s->fragments, s->truncated, s->malformed, s->unsupported,
                dropped, s->alerts, s->evictions);
        return;
    }

    fprintf(out,
            "packets: %" PRIu64 " (tcp %" PRIu64 ", udp %" PRIu64
            ", arp %" PRIu64 ", dns queries %" PRIu64 ", fragments %" PRIu64
            ")\n",
            s->packets, s->tcp, s->udp, s->arp, s->dns_queries, s->fragments);
    fprintf(out,
            "not decoded: truncated %" PRIu64 ", malformed %" PRIu64
            ", unsupported %" PRIu64 "\n",
            s->truncated, s->malformed, s->unsupported);
    if (s->live)
        fprintf(out, "dropped by libpcap: %s\n", dropped);
    fprintf(out, "alerts: %" PRIu64 "\n", s->alerts);
    if (s->evictions > 0)
        fprintf(out,
                "warning: a state table was full and %" PRIu64
                " entries were evicted, so some activity may have been missed\n",
                s->evictions);
}
