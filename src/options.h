#ifndef NETSENTRY_OPTIONS_H
#define NETSENTRY_OPTIONS_H

#include <stdbool.h>
#include <stdio.h>

#include "detect.h"

struct options {
    const char *file;      /* -r, or NULL */
    const char *interface; /* -i, or NULL */
    bool json;
    bool show_dns;
    struct detect_config detect;
};

enum options_result { OPTIONS_OK, OPTIONS_HELP, OPTIONS_ERROR };

/* Prints the reason to stderr when it returns OPTIONS_ERROR. */
enum options_result parse_options(int argc, char **argv,
                                  struct options *options);
void print_usage(FILE *out);

#endif
