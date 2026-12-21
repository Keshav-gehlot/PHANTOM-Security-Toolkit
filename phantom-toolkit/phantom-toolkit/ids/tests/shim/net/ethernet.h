/* Test-only shim for <net/ethernet.h> on MinGW. */
#ifndef PHANTOM_SHIM_NET_ETHERNET_H
#define PHANTOM_SHIM_NET_ETHERNET_H

#include <stdint.h>

struct ethhdr {
    uint8_t  h_dest[6];
    uint8_t  h_source[6];
    uint16_t h_proto;
};

#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define ETH_P_ARP 0x0806

#endif /* PHANTOM_SHIM_NET_ETHERNET_H */
