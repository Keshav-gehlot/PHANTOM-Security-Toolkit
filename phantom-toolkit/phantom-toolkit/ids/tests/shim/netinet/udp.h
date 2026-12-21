/* Test-only shim for <netinet/udp.h> on MinGW. */
#ifndef PHANTOM_SHIM_NETINET_UDP_H
#define PHANTOM_SHIM_NETINET_UDP_H

#include <stdint.h>

struct udphdr {
    uint16_t source;
    uint16_t dest;
    uint16_t len;
    uint16_t check;
};

#endif /* PHANTOM_SHIM_NETINET_UDP_H */
