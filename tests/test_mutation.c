/* Runs the fuzz entry point on damaged copies of valid frames. There is no
 * coverage feedback as in libFuzzer, but it needs no special compiler and does
 * exactly the same thing on every run. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "frames.h"

#define MAX_FRAME 128
#define RANDOM_ROUNDS 200000

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static unsigned long inputs;

/* The copy is exactly len bytes long, so that one byte too far is an error
 * AddressSanitizer and Valgrind can see. */
static void try_input(const uint8_t *frame, size_t len)
{
    uint8_t *copy = malloc(len > 0 ? len : 1);
    if (copy == NULL)
        abort();
    memcpy(copy, frame, len);
    LLVMFuzzerTestOneInput(copy, len);
    free(copy);
    inputs++;
}

/* xorshift32 with a fixed seed. rand() differs between systems. */
static uint32_t next_random(void)
{
    static uint32_t state = 2463534242u;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

static void every_value_of_every_byte(const uint8_t *frame, size_t len)
{
    uint8_t changed[MAX_FRAME];
    memcpy(changed, frame, len);
    for (size_t at = 0; at < len; at++) {
        for (unsigned value = 0; value < 256; value++) {
            changed[at] = (uint8_t)value;
            try_input(changed, len);
        }
        changed[at] = frame[at];
    }
}

static void random_changes(const uint8_t *frame, size_t len)
{
    for (int round = 0; round < RANDOM_ROUNDS; round++) {
        uint8_t changed[MAX_FRAME];
        memcpy(changed, frame, len);

        uint32_t changes = 1 + next_random() % 4;
        for (uint32_t i = 0; i < changes; i++)
            changed[next_random() % len] = (uint8_t)(next_random() >> 8);

        /* Half of the inputs are also cut short. */
        size_t new_len = next_random() % 2 == 0 ? len : next_random() % len;
        try_input(changed, new_len);
    }
}

int main(void)
{
    const struct {
        const uint8_t *bytes;
        size_t len;
    } seeds[] = {
        {frame_tcp4, sizeof(frame_tcp4)},
        {frame_dns4, sizeof(frame_dns4)},
        {frame_tcp6, sizeof(frame_tcp6)},
        {frame_arp, sizeof(frame_arp)},
    };

    for (size_t i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++) {
        for (size_t len = 0; len <= seeds[i].len; len++)
            try_input(seeds[i].bytes, len);
        every_value_of_every_byte(seeds[i].bytes, seeds[i].len);
        random_changes(seeds[i].bytes, seeds[i].len);
    }
    printf("%lu inputs\n", inputs);
    return 0;
}
