#ifndef NETSENTRY_CHECK_H
#define NETSENTRY_CHECK_H

#include <stdio.h>

/* Unlike assert, this also works in release builds and keeps going after a
 * failure. Each test program returns check_result() from main. */
static int check_failures;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__,         \
                    #condition);                                               \
            check_failures++;                                                  \
        }                                                                      \
    } while (0)

static inline int check_result(void)
{
    return check_failures == 0 ? 0 : 1;
}

#endif
