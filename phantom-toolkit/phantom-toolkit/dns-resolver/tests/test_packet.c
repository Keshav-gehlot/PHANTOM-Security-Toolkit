/* test_packet.c — unit tests for the DNS packet builder/parser.
 * Synthetic packets only: no network is used. Builds on Linux (CI) and with
 * MinGW on Windows (-lws2_32 for inet_ntop). */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include "dns.h"

static int failures = 0;

static void check(int cond, const char *name) {
    if (cond) {
        printf("ok   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static int put_header(uint8_t *buf, uint16_t flags, uint16_t qd,
                      uint16_t an, uint16_t ns, uint16_t ar) {
    put16(buf + 0, 0x1234);
    put16(buf + 2, flags);
    put16(buf + 4, qd);
    put16(buf + 6, an);
    put16(buf + 8, ns);
    put16(buf + 10, ar);
    return 12;
}

/* Encode a well-formed dotted name (test helper, no validation). */
static int put_name(uint8_t *buf, const char *name) {
    int pos = 0;
    const char *s = name;
    while (*s) {
        const char *dot = strchr(s, '.');
        int len = dot ? (int)(dot - s) : (int)strlen(s);
        buf[pos++] = (uint8_t)len;
        memcpy(buf + pos, s, (size_t)len);
        pos += len;
        if (!dot) break;
        s = dot + 1;
    }
    buf[pos++] = 0;
    return pos;
}

static int put_question(uint8_t *buf, int off, const char *name, uint16_t qtype) {
    off += put_name(buf + off, name);
    put16(buf + off, qtype); off += 2;
    put16(buf + off, DNS_C_IN); off += 2;
    return off;
}

/* Append an RR whose owner name is a pointer to the question at offset 12. */
static int put_rr_ptr(uint8_t *buf, int off, uint16_t type,
                      const uint8_t *rdata, uint16_t rdlen) {
    put16(buf + off, 0xC00C); off += 2;
    put16(buf + off, type);   off += 2;
    put16(buf + off, DNS_C_IN); off += 2;
    put32(buf + off, 300);    off += 4;
    put16(buf + off, rdlen);  off += 2;
    if (rdata && rdlen) memcpy(buf + off, rdata, rdlen);
    return off + rdlen;
}

static int build_a_response(uint8_t *buf, uint16_t flags) {
    static const uint8_t ip[4] = {93, 184, 216, 34};
    int off = put_header(buf, flags, 1, 1, 0, 0);
    off = put_question(buf, off, "example.com", DNS_T_A);
    off = put_rr_ptr(buf, off, DNS_T_A, ip, 4);
    return off;
}

static int build_with_rdata(uint8_t *buf, uint16_t type,
                            const uint8_t *rdata, uint16_t rdlen) {
    int off = put_header(buf, 0x8180, 1, 1, 0, 0);
    off = put_question(buf, off, "example.com", type);
    off = put_rr_ptr(buf, off, type, rdata, rdlen);
    return off;
}

static void test_build_query(void) {
    uint8_t q1[512], q2[512];
    int n1 = dns_build_query(q1, sizeof(q1), "example.com", DNS_T_A, 0xBEEF);
    check(n1 == 29, "build_query length for example.com is 29");
    check(q1[0] == 0xBE && q1[1] == 0xEF, "build_query writes the id");
    check(q1[2] == 0x01 && q1[3] == 0x00, "build_query sets RD");
    check(q1[4] == 0 && q1[5] == 1 && q1[6] == 0 && q1[7] == 0,
          "build_query sets qdcount=1 and no answers");
    check(q1[12] == 7 && memcmp(q1 + 13, "example", 7) == 0 &&
          q1[20] == 3 && memcmp(q1 + 21, "com", 3) == 0 && q1[24] == 0,
          "build_query encodes labels and root");
    check(q1[25] == 0 && q1[26] == DNS_T_A && q1[27] == 0 && q1[28] == DNS_C_IN,
          "build_query writes qtype and qclass");

    int n2 = dns_build_query(q2, sizeof(q2), "example.com.", DNS_T_A, 0xBEEF);
    check(n2 == n1 && memcmp(q1, q2, (size_t)n1) == 0,
          "trailing dot gives identical absolute name");

    check(dns_build_query(q1, sizeof(q1), "", DNS_T_A, 1) == -1,
          "empty name refused");
    check(dns_build_query(q1, sizeof(q1), ".", DNS_T_A, 1) == -1,
          "root-only name refused");
    check(dns_build_query(q1, sizeof(q1), "a..b", DNS_T_A, 1) == -1,
          "empty label refused");
    check(dns_build_query(q1, sizeof(q1), ".example.com", DNS_T_A, 1) == -1,
          "leading dot refused");

    char label[65];
    memset(label, 'a', 64);
    label[64] = '\0';
    check(dns_build_query(q1, sizeof(q1), label, DNS_T_A, 1) == -1,
          "64-byte label refused");

    char longname[300];
    int p = 0;
    for (int i = 0; i < 4; i++) {
        if (i) longname[p++] = '.';
        memset(longname + p, 'a' + i, 63);
        p += 63;
    }
    longname[p] = '\0';
    check(dns_build_query(q1, sizeof(q1), longname, DNS_T_A, 1) == -1,
          "wire name longer than 255 bytes refused");

    /* 63+63+63+61 = 250 chars, wire length 255: the largest legal name. */
    p = 0;
    int lens[4] = {63, 63, 63, 61};
    for (int i = 0; i < 4; i++) {
        if (i) longname[p++] = '.';
        memset(longname + p, 'a' + i, (size_t)lens[i]);
        p += lens[i];
    }
    longname[p] = '\0';
    check(dns_build_query(q1, sizeof(q1), longname, DNS_T_A, 1) == 12 + 255 + 4,
          "wire name of exactly 255 bytes accepted");

    check(dns_build_query(NULL, 512, "a.com", DNS_T_A, 1) == -1,
          "NULL buffer refused");
    check(dns_build_query(q1, sizeof(q1), NULL, DNS_T_A, 1) == -1,
          "NULL name refused");
    check(dns_build_query(q1, 11, "a.com", DNS_T_A, 1) == -1,
          "header-only buffer refused");
    check(dns_build_query(q1, 14, "a.com", DNS_T_A, 1) == -1,
          "buffer without question tail refused");
}

static void test_parse_valid(void) {
    uint8_t pkt[512];
    dns_response_t resp;

    int len = build_a_response(pkt, 0x8180);
    check(len == 45, "A response fixture length is 45");
    check(dns_parse_response(pkt, len, &resp) == 0, "valid A response parses");
    check(resp.rcode == 0 && resp.nanswers == 1 &&
          resp.nauthority == 0 && resp.nadditional == 0,
          "valid A response counts");
    check(strcmp(resp.answers[0].name, "example.com") == 0,
          "compressed owner name decoded");
    check(resp.answers[0].type == DNS_T_A && resp.answers[0].rclass == DNS_C_IN,
          "A record type/class");
    check(resp.answers[0].ttl == 300, "A record ttl");
    check(memcmp(&resp.answers[0].ip, pkt + 41, 4) == 0 &&
          strcmp(resp.answers[0].rdata, "93.184.216.34") == 0,
          "A record address decoded");

    len = build_a_response(pkt, 0x8183);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.rcode == 3,
          "rcode preserved (NXDOMAIN)");

    /* AAAA */
    static const uint8_t v6[16] = {
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    len = build_with_rdata(pkt, DNS_T_AAAA, v6, 16);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          memcmp(resp.answers[0].ipv6, v6, 16) == 0 &&
          strcmp(resp.answers[0].rdata, "2001:db8::1") == 0,
          "AAAA record decoded");

    /* CNAME via compression pointer */
    static const uint8_t cname[2] = {0xC0, 0x0C};
    len = build_with_rdata(pkt, DNS_T_CNAME, cname, 2);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          strcmp(resp.answers[0].rdata, "example.com") == 0,
          "CNAME pointer decoded");

    /* Uncompressed CNAME (label + pointer) and NS/PTR share the path */
    static const uint8_t www[6] = {3, 'w', 'w', 'w', 0xC0, 0x0C};
    len = build_with_rdata(pkt, DNS_T_CNAME, www, 6);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          strcmp(resp.answers[0].rdata, "www.example.com") == 0,
          "CNAME label followed by pointer decoded");

    static const uint8_t ns1[6] = {3, 'n', 's', '1', 0xC0, 0x0C};
    len = build_with_rdata(pkt, DNS_T_NS, ns1, 6);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          resp.answers[0].type == DNS_T_NS &&
          strcmp(resp.answers[0].rdata, "ns1.example.com") == 0,
          "NS name decoded");

    len = build_with_rdata(pkt, DNS_T_PTR, cname, 2);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          resp.answers[0].type == DNS_T_PTR &&
          strcmp(resp.answers[0].rdata, "example.com") == 0,
          "PTR pointer decoded");

    /* MX: priority + pointer */
    static const uint8_t mx[4] = {0x00, 0x0A, 0xC0, 0x0C};
    len = build_with_rdata(pkt, DNS_T_MX, mx, 4);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          resp.answers[0].priority == 10 &&
          strcmp(resp.answers[0].rdata, "10 example.com") == 0,
          "MX priority and host decoded");

    /* TXT: first character-string */
    static const uint8_t txt[4] = {3, 'a', 'b', 'c'};
    len = build_with_rdata(pkt, DNS_T_TXT, txt, 4);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          strcmp(resp.answers[0].rdata, "abc") == 0,
          "TXT first character-string decoded");

    /* TXT length byte claiming more than the RDATA holds is clamped */
    static const uint8_t txt_over[3] = {0xFF, 'a', 'b'};
    len = build_with_rdata(pkt, DNS_T_TXT, txt_over, 3);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          strcmp(resp.answers[0].rdata, "ab") == 0,
          "TXT length byte clamped to rdlen");

    len = build_with_rdata(pkt, DNS_T_TXT, NULL, 0);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          resp.answers[0].rdata[0] == '\0',
          "TXT with rdlen 0 yields empty rdata");

    /* Unknown type keeps a size description */
    static const uint8_t unk[2] = {0xDE, 0xAD};
    len = build_with_rdata(pkt, 99, unk, 2);
    check(dns_parse_response(pkt, len, &resp) == 0 && resp.nanswers == 1 &&
          strcmp(resp.answers[0].rdata, "[2 bytes ?]") == 0,
          "unknown RR type described by length");
}

static void test_parse_malformed(void) {
    uint8_t pkt[512];
    dns_response_t resp;

    check(dns_parse_response(NULL, 12, &resp) == -1, "NULL buffer refused");
    check(dns_parse_response(pkt, 11, NULL) == -1, "NULL response refused");
    memset(pkt, 0, sizeof(pkt));
    check(dns_parse_response(pkt, 0, &resp) == -1, "zero length refused");
    check(dns_parse_response(pkt, 11, &resp) == -1, "short header refused");

    /* Truncated question */
    put_header(pkt, 0x8180, 1, 0, 0, 0);
    check(dns_parse_response(pkt, 12, &resp) == -1,
          "missing question refused");

    int off = put_header(pkt, 0x8180, 1, 0, 0, 0);
    off += put_name(pkt + off, "a");
    put16(pkt + off, DNS_T_A); off += 2;
    put16(pkt + off, DNS_C_IN); off += 1;       /* only 3 of 4 bytes */
    check(dns_parse_response(pkt, off, &resp) == -1,
          "question cut inside qtype/qclass refused");

    /* Compression pointer loops */
    put_header(pkt, 0x8180, 1, 0, 0, 0);
    pkt[12] = 0xC0; pkt[13] = 0x0C;
    check(dns_parse_response(pkt, 16, &resp) == -1,
          "self-referential compression pointer refused");

    put_header(pkt, 0x8180, 1, 0, 0, 0);
    pkt[12] = 0xC0; pkt[13] = 0xFF;
    check(dns_parse_response(pkt, 16, &resp) == -1,
          "out-of-bounds compression pointer refused");

    put_header(pkt, 0x8180, 1, 0, 0, 0);
    pkt[12] = 0xC0;
    check(dns_parse_response(pkt, 13, &resp) == -1,
          "pointer missing its second byte refused");

    put_header(pkt, 0x8180, 1, 0, 0, 0);
    pkt[12] = 0x40; pkt[13] = 'a'; pkt[14] = 0;
    put16(pkt + 15, DNS_T_A); put16(pkt + 17, DNS_C_IN);
    check(dns_parse_response(pkt, 19, &resp) == -1,
          "reserved label type refused");

    put_header(pkt, 0x8180, 1, 0, 0, 0);
    pkt[12] = 10; pkt[13] = 'a'; pkt[14] = 'b'; pkt[15] = 'c';
    check(dns_parse_response(pkt, 16, &resp) == -1,
          "label running past the packet refused");

    /* Name with >255 output characters */
    off = put_header(pkt, 0x8180, 1, 0, 0, 0);
    for (int i = 0; i < 5; i++) {
        pkt[off++] = 60;
        memset(pkt + off, 'a' + i, 60);
        off += 60;
    }
    pkt[off++] = 0;
    put16(pkt + off, DNS_T_A); off += 2;
    put16(pkt + off, DNS_C_IN); off += 2;
    check(dns_parse_response(pkt, off, &resp) == -1,
          "name longer than the output buffer refused");
}

static void test_length_fields(void) {
    uint8_t pkt[512];
    dns_response_t resp;

    int full = build_a_response(pkt, 0x8180);
    check(full == 45, "fixture length");
    for (int cut = 12; cut < full; cut++) {
        if (cut == 12 + 13 + 4) continue;   /* exactly after the question */
        if (dns_parse_response(pkt, cut, &resp) != -1) {
            char name[64];
            snprintf(name, sizeof(name), "truncated answer at %d refused", cut);
            check(0, name);
            return;
        }
    }
    check(1, "every truncated answer (no TC) is refused");

    /* Same truncation with TC set is a valid partial response */
    build_a_response(pkt, 0x8380);          /* QR|TC|RD|RA */
    check(dns_parse_response(pkt, 40, &resp) == 0 && resp.nanswers == 0,
          "truncated answer with TC set returns partial response");

    /* RDATA length larger than the bytes that follow */
    int off = build_a_response(pkt, 0x8180);
    put16(pkt + off - 4 - 2, 200);          /* rdlen field of the A record */
    check(dns_parse_response(pkt, full, &resp) == -1,
          "rdlen past end of packet refused");

    /* CNAME rdlen 0, MX rdlen 2 are impossible to decode */
    off = build_with_rdata(pkt, DNS_T_CNAME, NULL, 0);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "CNAME with rdlen 0 refused");
    off = build_with_rdata(pkt, DNS_T_NS, NULL, 0);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "NS with rdlen 0 refused");
    static const uint8_t mx_short[2] = {0x00, 0x0A};
    off = build_with_rdata(pkt, DNS_T_MX, mx_short, 2);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "MX without host name refused");

    /* Fixed-size RDATA types must have exactly the right length */
    static const uint8_t four[4] = {1, 2, 3, 4};
    static const uint8_t three[3] = {1, 2, 3};
    static const uint8_t five[5] = {1, 2, 3, 4, 5};
    off = build_with_rdata(pkt, DNS_T_A, three, 3);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "A record with rdlen 3 refused");
    off = build_with_rdata(pkt, DNS_T_A, five, 5);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "A record with rdlen 5 refused");
    off = build_with_rdata(pkt, DNS_T_AAAA, four, 4);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "AAAA record with rdlen 4 refused");

    /* Names in RDATA must consume the whole RDATA field */
    static const uint8_t cname_junk[3] = {0xC0, 0x0C, 0x00};
    off = build_with_rdata(pkt, DNS_T_CNAME, cname_junk, 3);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "CNAME with trailing RDATA byte refused");
    /* rdata starts at 12 + (13+4) + (2+10) = 41; pointer to itself loops */
    static const uint8_t cname_loop[2] = {0xC0, 41};
    off = build_with_rdata(pkt, DNS_T_CNAME, cname_loop, 2);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "CNAME pointer loop inside RDATA refused");
    static const uint8_t mx_junk[5] = {0x00, 0x0A, 0xC0, 0x0C, 0xFF};
    off = build_with_rdata(pkt, DNS_T_MX, mx_junk, 5);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "MX with trailing RDATA byte refused");

    /* Header claims more questions than the packet holds */
    put_header(pkt, 0x8180, 2, 0, 0, 0);
    off = put_question(pkt, 12, "a.com", DNS_T_A);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "qdcount larger than packet refused");

    /* Header claims one answer but there is none (and no TC) */
    put_header(pkt, 0x8180, 1, 1, 0, 0);
    off = put_question(pkt, 12, "a.com", DNS_T_A);
    check(dns_parse_response(pkt, off, &resp) == -1,
          "missing answer refused without TC");
    put_header(pkt, 0x8380, 1, 1, 0, 0);
    off = put_question(pkt, 12, "a.com", DNS_T_A);
    check(dns_parse_response(pkt, off, &resp) == 0 && resp.nanswers == 0,
          "missing answer with TC accepted as partial");

    /* Two answers, the second one truncated */
    off = put_header(pkt, 0x8180, 1, 2, 0, 0);
    off = put_question(pkt, off, "example.com", DNS_T_A);
    static const uint8_t ip[4] = {1, 2, 3, 4};
    off = put_rr_ptr(pkt, off, DNS_T_A, ip, 4);
    off = put_rr_ptr(pkt, off, DNS_T_A, ip, 4);
    check(dns_parse_response(pkt, off - 2, &resp) == -1,
          "second truncated answer refused without TC");
    put16(pkt + 2, 0x8380);                 /* TC */
    check(dns_parse_response(pkt, off - 2, &resp) == 0 && resp.nanswers == 1,
          "second truncated answer with TC keeps first answer");

    /* Answer count is capped at DNS_MAX_RR */
    uint8_t big[1600];
    int p = put_header(big, 0x8180, 1, 70, 0, 0);
    p = put_question(big, p, "example.com", DNS_T_A);
    for (int i = 0; i < 70; i++)
        p = put_rr_ptr(big, p, DNS_T_A, ip, 4);
    check(dns_parse_response(big, p, &resp) == 0 && resp.nanswers == DNS_MAX_RR,
          "answer list capped at DNS_MAX_RR");
}

int main(void) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    test_build_query();
    test_parse_valid();
    test_parse_malformed();
    test_length_fields();
#ifdef _WIN32
    WSACleanup();
#endif
    printf("%s: %d failure(s)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
