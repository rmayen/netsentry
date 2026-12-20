#ifndef NETSENTRY_FRAMES_H
#define NETSENTRY_FRAMES_H

/* Valid frames for the parser tests to use as they are or to damage. The
 * offsets below are from the start of the frame. */

#include <stddef.h>
#include <stdint.h>

#define IP_AT 14
#define IPV4_L4_AT 34
#define IPV6_L4_AT 54

/* 192.0.2.10:40000 -> 198.51.100.20:80, SYN, sequence 0x01020304 */
static const uint8_t frame_tcp4[] = {
    0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00,
    0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0,
    192, 0, 2, 10, 198, 51, 100, 20,
    0x9C, 0x40, 0, 80, 1, 2, 3, 4, 0x0A, 0x0B, 0x0C, 0x0D,
    0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0,
};

/* 192.0.2.10:40000 -> 198.51.100.53:53, query for example.com, type A */
static const uint8_t frame_dns4[] = {
    0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00,
    0x45, 0, 0, 57, 0, 1, 0, 0, 64, 17, 0, 0,
    192, 0, 2, 10, 198, 51, 100, 53,
    0x9C, 0x40, 0, 53, 0, 37, 0, 0,
    0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
    7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
    0, 1, 0, 1,
};

/* [2001:db8::1]:40000 -> [2001:db8::2]:443, SYN */
static const uint8_t frame_tcp6[] = {
    0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x86, 0xDD,
    0x60, 0, 0, 0, 0, 20, 6, 64,
    0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    0x9C, 0x40, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0,
    0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0,
};

/* Reply: 192.0.2.1 is at 02:00:00:00:00:01 */
static const uint8_t frame_arp[] = {
    0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x06,
    0, 1, 0x08, 0x00, 6, 4, 0, 2,
    0x02, 0, 0, 0, 0, 1, 192, 0, 2, 1,
    0x02, 0, 0, 0, 0, 2, 192, 0, 2, 10,
};

#endif
