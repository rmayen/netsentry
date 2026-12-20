/* The fuzz entry point. libFuzzer calls it with generated input, and
 * tests/test_mutation.c calls it with damaged copies of valid frames. */

#include <stdlib.h>
#include <string.h>

#include "packet.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void require(bool condition)
{
    if (!condition)
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct packet p;
    parse_packet(data, size, &p);

    /* The sanitizers catch bad reads. These catch impossible results. */
    require(!(p.has_arp && p.has_ip));
    require(!(p.has_tcp && p.has_udp));
    require(!(p.has_tcp || p.has_udp || p.is_fragment) || p.has_ip);
    require(!p.has_dns || (p.has_udp && p.dst_port == 53 && !p.is_fragment));
    require(!p.has_ip || p.src.version == 4 || p.src.version == 6);
    if (p.has_dns) {
        require(memchr(p.dns.name, '\0', sizeof(p.dns.name)) != NULL);
        require(p.dns.name[0] != '\0');
        for (const char *c = p.dns.name; *c != '\0'; c++)
            require(*c > ' ' && *c < 127);
    }
    return 0;
}
