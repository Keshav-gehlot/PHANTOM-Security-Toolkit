/* Test-only shim for <netinet/ip_icmp.h> on MinGW (8-byte ICMP header). */
#ifndef PHANTOM_SHIM_NETINET_IP_ICMP_H
#define PHANTOM_SHIM_NETINET_IP_ICMP_H

#include <stdint.h>

struct icmphdr {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    union {
        struct {
            uint16_t id;
            uint16_t sequence;
        } echo;
        uint32_t gateway;
    } un;
};

#define ICMP_ECHOREPLY 0
#define ICMP_ECHO      8

#endif /* PHANTOM_SHIM_NETINET_IP_ICMP_H */
