#ifndef NETSENTRY_DNS_H
#define NETSENTRY_DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bytes.h"

/*
 * A name is at most 255 bytes on the wire. Each byte becomes at most 4
 * characters of text (a \DDD escape), so 1024 always has room.
 */
#define DNS_NAME_TEXT_SIZE 1024

struct dns_query {
    char name[DNS_NAME_TEXT_SIZE]; /* printable ASCII, NUL-terminated */
    uint16_t type;
};

/*
 * Reads the first question of a DNS query. *found stays false, with PARSE_OK,
 * for messages that are not standard queries, such as responses.
 */
enum parse_status parse_dns_query(const uint8_t *data, size_t captured,
                                  size_t length, struct dns_query *out,
                                  bool *found);

#endif
