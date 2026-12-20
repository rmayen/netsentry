#ifndef NETSENTRY_BYTES_H
#define NETSENTRY_BYTES_H

#include <stddef.h>
#include <stdint.h>

enum parse_status {
    PARSE_OK,
    PARSE_TRUNCATED,   /* the capture ends before the header does */
    PARSE_MALFORMED,   /* a field contradicts the protocol or another field */
    PARSE_UNSUPPORTED, /* valid as far as we can tell, but not decoded */
};

/*
 * Every parser calls this before it reads. "length" is how many bytes the
 * enclosing protocol says exist, and "captured" is how many we really have.
 * captured is never larger than length.
 */
static inline enum parse_status check_bounds(size_t need, size_t captured,
                                             size_t length)
{
    if (need > length)
        return PARSE_MALFORMED;
    if (need > captured)
        return PARSE_TRUNCATED;
    return PARSE_OK;
}

/*
 * Network byte order is big-endian. Building the value from single bytes works
 * on any host and has no alignment requirement, unlike casting to a struct.
 */
static inline uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

#endif
