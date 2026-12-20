#include "dns.h"

#define DNS_HEADER_LEN 12
#define DNS_MAX_LABEL 63
#define DNS_MAX_NAME 255

/* QR bit (response) and the 4-bit opcode. Both are zero in a normal query. */
#define DNS_RESPONSE_OR_OPCODE 0xF800

/* Writes one name byte as text. Anything unprintable becomes \DDD, so a
 * hostile name cannot send control codes to the terminal. */
static size_t append_byte(char *text, uint8_t byte)
{
    if (byte > ' ' && byte < 127 && byte != '.' && byte != '\\') {
        text[0] = (char)byte;
        return 1;
    }
    text[0] = '\\';
    text[1] = (char)('0' + byte / 100);
    text[2] = (char)('0' + byte / 10 % 10);
    text[3] = (char)('0' + byte % 10);
    return 4;
}

/*
 * A name is a list of labels, each with a length byte in front, ended by a
 * zero length. Lengths above 63 are compression pointers or reserved. The first
 * question has no earlier name to point to, so those are malformed here. That
 * also means there are no pointer loops to worry about.
 */
static enum parse_status read_name(const uint8_t *data, size_t captured,
                                   size_t length, size_t *offset, char *text)
{
    size_t start = *offset;
    size_t pos = start;
    size_t text_len = 0;

    for (;;) {
        enum parse_status status = check_bounds(pos + 1, captured, length);
        if (status != PARSE_OK)
            return status;

        size_t label_len = data[pos++];
        if (label_len == 0)
            break;
        /* The + 1 leaves room for the final zero byte. */
        if (label_len > DNS_MAX_LABEL ||
            pos - start + label_len + 1 > DNS_MAX_NAME)
            return PARSE_MALFORMED;

        status = check_bounds(pos + label_len, captured, length);
        if (status != PARSE_OK)
            return status;

        if (text_len > 0)
            text[text_len++] = '.';
        for (size_t i = 0; i < label_len; i++)
            text_len += append_byte(text + text_len, data[pos + i]);
        pos += label_len;
    }

    if (text_len == 0)
        text[text_len++] = '.'; /* the root name */
    text[text_len] = '\0';
    *offset = pos;
    return PARSE_OK;
}

enum parse_status parse_dns_query(const uint8_t *data, size_t captured,
                                  size_t length, struct dns_query *out,
                                  bool *found)
{
    *found = false;

    enum parse_status status = check_bounds(DNS_HEADER_LEN, captured, length);
    if (status != PARSE_OK)
        return status;
    if ((read_be16(data + 2) & DNS_RESPONSE_OR_OPCODE) != 0)
        return PARSE_OK;
    if (read_be16(data + 4) == 0)
        return PARSE_MALFORMED; /* a query with no question */

    size_t offset = DNS_HEADER_LEN;
    status = read_name(data, captured, length, &offset, out->name);
    if (status != PARSE_OK)
        return status;

    /* The name is followed by a 2-byte type and a 2-byte class. */
    status = check_bounds(offset + 4, captured, length);
    if (status != PARSE_OK)
        return status;

    out->type = read_be16(data + offset);
    *found = true;
    return PARSE_OK;
}
