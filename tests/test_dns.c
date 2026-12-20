#include "dns.h"

#include <string.h>

#include "check.h"

struct message {
    uint8_t bytes[512];
    size_t len;
};

static void add(struct message *m, const void *bytes, size_t len)
{
    memcpy(m->bytes + m->len, bytes, len);
    m->len += len;
}

/* A standard query header that announces one question. */
static struct message new_query(void)
{
    struct message m = {0};
    add(&m, (uint8_t[]){0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 12);
    return m;
}

static void add_label(struct message *m, char fill, uint8_t len)
{
    char label[255];
    memset(label, fill, sizeof(label));
    add(m, &len, 1);
    add(m, label, len);
}

/* Ends the name and adds a type and class. */
static void end_question(struct message *m, uint8_t type)
{
    add(m, (uint8_t[]){0, 0, type, 0, 1}, 5);
}

static enum parse_status parse(const struct message *m, struct dns_query *q,
                               bool *found)
{
    return parse_dns_query(m->bytes, m->len, m->len, q, found);
}

static void test_names(void)
{
    struct dns_query q;
    bool found;

    struct message m = new_query();
    add_label(&m, 'a', 3);
    add_label(&m, 'b', 2);
    end_question(&m, 28);
    CHECK(parse(&m, &q, &found) == PARSE_OK && found);
    CHECK(strcmp(q.name, "aaa.bb") == 0 && q.type == 28);

    m = new_query();
    end_question(&m, 2);
    CHECK(parse(&m, &q, &found) == PARSE_OK && found);
    CHECK(strcmp(q.name, ".") == 0);

    /* Escape code, dot, backslash, space and a high byte inside one label. */
    m = new_query();
    add(&m, "\x07" "a\x1b.\\ \xff\"", 8);
    end_question(&m, 1);
    CHECK(parse(&m, &q, &found) == PARSE_OK && found);
    CHECK(strcmp(q.name, "a\\027\\046\\092\\032\\255\"") == 0);
}

static void test_length_limits(void)
{
    struct dns_query q;
    bool found;

    /* 3 * 64 + 62 + 1 = 255 bytes, the longest legal name. Every byte needs an
     * escape, which is also the longest possible text. */
    struct message m = new_query();
    for (int i = 0; i < 3; i++)
        add_label(&m, '\x01', 63);
    add_label(&m, '\x01', 61);
    end_question(&m, 1);
    CHECK(parse(&m, &q, &found) == PARSE_OK && found);
    CHECK(strlen(q.name) == 250 * 4 + 3);

    m = new_query();
    for (int i = 0; i < 3; i++)
        add_label(&m, 'a', 63);
    add_label(&m, 'a', 62);
    end_question(&m, 1);
    CHECK(parse(&m, &q, &found) == PARSE_MALFORMED && !found);

    m = new_query();
    add_label(&m, 'a', 64);
    end_question(&m, 1);
    CHECK(parse(&m, &q, &found) == PARSE_MALFORMED && !found);
}

static void test_compression_pointer_is_rejected(void)
{
    struct dns_query q;
    bool found;

    /* A pointer to itself, which would loop in a parser that follows it. */
    struct message m = new_query();
    add(&m, (uint8_t[]){0xC0, 12, 0, 1, 0, 1}, 6);
    CHECK(parse(&m, &q, &found) == PARSE_MALFORMED && !found);
}

static void test_not_a_query(void)
{
    struct dns_query q;
    bool found;

    struct message m = new_query();
    add_label(&m, 'a', 3);
    end_question(&m, 1);

    m.bytes[2] = 0x81; /* response */
    CHECK(parse(&m, &q, &found) == PARSE_OK && !found);
    m.bytes[2] = 0x28; /* dynamic update opcode */
    CHECK(parse(&m, &q, &found) == PARSE_OK && !found);
    m.bytes[2] = 0x01;
    m.bytes[5] = 0; /* no questions */
    CHECK(parse(&m, &q, &found) == PARSE_MALFORMED && !found);
}

static void test_short_messages(void)
{
    struct dns_query q;
    bool found;

    struct message m = new_query();
    add_label(&m, 'a', 3);
    end_question(&m, 1);

    for (size_t len = 0; len < m.len; len++) {
        /* The message itself is short, or only the capture is. */
        CHECK(parse_dns_query(m.bytes, len, len, &q, &found) ==
              PARSE_MALFORMED);
        CHECK(!found);
        CHECK(parse_dns_query(m.bytes, len, m.len, &q, &found) ==
              PARSE_TRUNCATED);
        CHECK(!found);
    }
}

int main(void)
{
    test_names();
    test_length_limits();
    test_compression_pointer_is_rejected();
    test_not_a_query();
    test_short_messages();
    return check_result();
}
