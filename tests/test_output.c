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

int main(void)
{
    test_dropped_packets();
    return check_result();
}
