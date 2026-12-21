/* packet.c — DNS packet construction and parsing */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include "../include/dns.h"

/* Encode domain name as DNS labels. Rejects empty labels, labels longer than
 * 63 bytes and wire names longer than 255 bytes instead of truncating. */
static int encode_name(uint8_t *buf, int buflen, const char *name) {
    if (!buf || !name || buflen <= 0) return -1;
    int pos = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63) return -1;
        if (pos + 1 + (int)len >= buflen) return -1;
        if (pos + 1 + (int)len + 1 > 255) return -1;   /* include root label */
        buf[pos++] = (uint8_t)len;
        memcpy(buf + pos, p, len);
        pos += (int)len;
        if (!dot) break;
        p = dot + 1;
        if (*p == '\0') break;                         /* trailing dot: absolute */
    }
    if (pos == 0) return -1;                           /* empty name */
    if (pos + 1 > buflen) return -1;
    buf[pos++] = 0;                                    /* root label */
    return pos;
}

/* Decode a possibly compressed DNS name. Returns the offset just past the
 * name in the original stream, or -1 on any malformed/overlong name. */
static int decode_name(const uint8_t *pkt, int pktlen, int offset,
                       char *out, int outlen) {
    if (!pkt || !out || outlen <= 0 || offset < 0 || offset >= pktlen) return -1;
    int jumped = 0, orig_offset = offset, jump_count = 0;
    int out_pos = 0, terminated = 0;

    while (offset < pktlen) {
        uint8_t len = pkt[offset];
        if (len == 0) {
            if (!jumped) orig_offset = offset + 1;
            terminated = 1;
            break;
        }
        /* Pointer */
        if ((len & 0xC0) == 0xC0) {
            if (offset + 1 >= pktlen) return -1;
            int ptr = ((len & 0x3F) << 8) | pkt[offset + 1];
            if (ptr >= pktlen) return -1;
            if (!jumped) orig_offset = offset + 2;
            offset = ptr;
            jumped = 1;
            if (++jump_count > 20) return -1;
            continue;
        }
        if ((len & 0xC0) != 0) return -1;              /* reserved label type */
        offset++;
        if (offset + (int)len > pktlen) return -1;     /* label runs past packet */
        int need = (int)len + (out_pos > 0 ? 1 : 0) + 1; /* dot + label + NUL */
        if (out_pos + need > outlen) return -1;
        if (out_pos > 0) out[out_pos++] = '.';
        memcpy(out + out_pos, pkt + offset, (size_t)len);
        out_pos += len;
        offset  += len;
    }
    if (!terminated) return -1;
    out[out_pos] = '\0';
    return jumped ? orig_offset : offset + 1;
}

int dns_build_query(uint8_t *buf, int buflen, const char *name,
                    uint16_t qtype, uint16_t id) {
    if (!buf || !name || buflen < (int)sizeof(dns_hdr_t)) return -1;
    memset(buf, 0, (size_t)buflen);
    dns_hdr_t *hdr = (dns_hdr_t *)buf;
    hdr->id      = htons(id);
    hdr->flags   = htons(0x0100); /* RD=1 */
    hdr->qdcount = htons(1);

    int pos = (int)sizeof(dns_hdr_t);
    int nlen = encode_name(buf + pos, buflen - pos, name);
    if (nlen < 0) return -1;
    pos += nlen;

    if (pos + 4 > buflen) return -1;
    uint16_t qt = htons(qtype);
    uint16_t qc = htons(DNS_C_IN);
    memcpy(buf + pos, &qt, 2); pos += 2;
    memcpy(buf + pos, &qc, 2); pos += 2;

    return pos;
}

static const char *type_str(uint16_t t) {
    switch (t) {
        case DNS_T_A:    return "A";
        case DNS_T_AAAA: return "AAAA";
        case DNS_T_CNAME:return "CNAME";
        case DNS_T_MX:   return "MX";
        case DNS_T_NS:   return "NS";
        case DNS_T_PTR:  return "PTR";
        case DNS_T_TXT:  return "TXT";
        case DNS_T_SOA:  return "SOA";
        case DNS_T_SRV:  return "SRV";
        default:         return "?";
    }
}

static int parse_rr(const uint8_t *pkt, int pktlen, int offset,
                    dns_rr_t *rr) {
    char name[DNS_MAX_NAME] = {0};
    offset = decode_name(pkt, pktlen, offset, name, sizeof(name));
    if (offset < 0 || offset + 10 > pktlen) return -1;

    memcpy(rr->name, name, sizeof(rr->name));   /* same size, zero-filled */
    uint16_t tmp16;
    uint32_t tmp32;
    memcpy(&tmp16, pkt + offset, 2); rr->type   = ntohs(tmp16); offset += 2;
    memcpy(&tmp16, pkt + offset, 2); rr->rclass = ntohs(tmp16); offset += 2;
    memcpy(&tmp32, pkt + offset, 4); rr->ttl    = ntohl(tmp32); offset += 4;
    memcpy(&tmp16, pkt + offset, 2); uint16_t rdlen = ntohs(tmp16); offset += 2;

    if (rdlen > pktlen - offset) return -1;
    int rdata_end = offset + (int)rdlen;

    char rdata[512] = {0};
    if (rr->type == DNS_T_A) {
        if (rdlen != 4) return -1;
        memcpy(&rr->ip, pkt + offset, 4);
        inet_ntop(AF_INET, pkt + offset, rdata, sizeof(rdata));
    } else if (rr->type == DNS_T_AAAA) {
        if (rdlen != 16) return -1;
        memcpy(rr->ipv6, pkt + offset, 16);
        inet_ntop(AF_INET6, pkt + offset, rdata, sizeof(rdata));
    } else if (rr->type == DNS_T_CNAME || rr->type == DNS_T_NS ||
               rr->type == DNS_T_PTR) {
        /* RDATA is exactly one domain name; it must consume all of rdlen. */
        if (rdlen == 0 ||
            decode_name(pkt, rdata_end, offset, rdata, sizeof(rdata)) != rdata_end)
            return -1;
    } else if (rr->type == DNS_T_MX) {
        if (rdlen < 3) return -1;
        memcpy(&tmp16, pkt + offset, 2);
        rr->priority = ntohs(tmp16);
        char mx_host[DNS_MAX_NAME] = {0};
        if (decode_name(pkt, rdata_end, offset + 2, mx_host,
                        sizeof(mx_host)) != rdata_end)
            return -1;
        snprintf(rdata, sizeof(rdata), "%u %s", rr->priority, mx_host);
    } else if (rr->type == DNS_T_TXT) {
        /* First character-string; its length byte may not claim more than the
         * RDATA holds. */
        if (rdlen > 0) {
            int copy = pkt[offset];
            if (copy > (int)rdlen - 1) copy = (int)rdlen - 1;
            memcpy(rdata, pkt + offset + 1, (size_t)copy);
            rdata[copy] = '\0';
        }
    } else {
        snprintf(rdata, sizeof(rdata), "[%u bytes %s]", rdlen, type_str(rr->type));
    }
    memcpy(rr->rdata, rdata, sizeof(rr->rdata));   /* same size, zero-filled */
    return rdata_end;
}

int dns_parse_response(const uint8_t *buf, int len, dns_response_t *resp) {
    if (!buf || !resp || len < (int)sizeof(dns_hdr_t)) return -1;
    memset(resp, 0, sizeof(*resp));

    const dns_hdr_t *hdr = (const dns_hdr_t *)buf;
    uint16_t flags    = ntohs(hdr->flags);
    resp->rcode       = flags & DNS_RCODE_MASK;
    int truncated     = (flags & DNS_TC) != 0;
    int qdcount       = ntohs(hdr->qdcount);
    int ancount       = ntohs(hdr->ancount);
    int nscount       = ntohs(hdr->nscount);
    int arcount       = ntohs(hdr->arcount);

    int offset = (int)sizeof(dns_hdr_t);

    /* Skip questions */
    char tmp[DNS_MAX_NAME];
    for (int i = 0; i < qdcount; i++) {
        offset = decode_name(buf, len, offset, tmp, sizeof(tmp));
        if (offset < 0) return -1;
        if (offset + 4 > len) return -1;
        offset += 4; /* qtype + qclass */
    }

    /* Parse answers */
    for (int i = 0; i < ancount && resp->nanswers < DNS_MAX_RR; i++) {
        offset = parse_rr(buf, len, offset, &resp->answers[resp->nanswers]);
        if (offset < 0) return truncated ? 0 : -1;
        resp->nanswers++;
    }
    /* Parse authority */
    for (int i = 0; i < nscount && resp->nauthority < DNS_MAX_RR; i++) {
        offset = parse_rr(buf, len, offset, &resp->authority[resp->nauthority]);
        if (offset < 0) return truncated ? 0 : -1;
        resp->nauthority++;
    }
    /* Parse additional */
    for (int i = 0; i < arcount && resp->nadditional < DNS_MAX_RR; i++) {
        offset = parse_rr(buf, len, offset, &resp->additional[resp->nadditional]);
        if (offset < 0) return truncated ? 0 : -1;
        resp->nadditional++;
    }
    return 0;
}
