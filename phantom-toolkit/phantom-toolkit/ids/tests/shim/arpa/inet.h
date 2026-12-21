/* Test-only shim for <arpa/inet.h> on MinGW: byte-order helpers only.
 * Avoids <winsock2.h>/<windows.h>, whose "interface" macro would collide
 * with the config_t field name in ids.h. */
#ifndef PHANTOM_SHIM_ARPA_INET_H
#define PHANTOM_SHIM_ARPA_INET_H

#include <stdint.h>

#define ntohs(x) ((uint16_t)__builtin_bswap16((uint16_t)(x)))
#define ntohl(x) ((uint32_t)__builtin_bswap32((uint32_t)(x)))
#define htons(x) ntohs(x)
#define htonl(x) ntohl(x)

#endif /* PHANTOM_SHIM_ARPA_INET_H */
