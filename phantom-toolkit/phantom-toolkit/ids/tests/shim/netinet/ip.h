/* Test-only shim for <netinet/ip.h> on MinGW. Linux builds use the real
 * system header; the field layout mirrors the Linux x86 definition. */
#ifndef PHANTOM_SHIM_NETINET_IP_H
#define PHANTOM_SHIM_NETINET_IP_H

#include <stdint.h>

struct iphdr {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    uint8_t version:4, ihl:4;
#else
    uint8_t ihl:4, version:4;
#endif
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
};

#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP 1
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

#endif /* PHANTOM_SHIM_NETINET_IP_H */
