/* test_rules.c — unit tests for the IDS packet matcher (src/rules.c).
 * Builds synthetic Ethernet/IPv4/TCP/ICMP frames; no network or pcap is
 * needed. alert_fire() is stubbed here to record what rules.c reports.
 * On Windows the test uses tests/shim headers and links ws2_32. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ids.h"

#define F_SYN 0x02
#define F_PSH 0x08
#define F_ACK 0x10

typedef struct {
    alert_type_t type;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t sport;
    uint16_t dport;
    char     detail[160];
} alert_rec_t;

#define MAX_ALERTS 512
static alert_rec_t g_alerts[MAX_ALERTS];
static int g_nalerts = 0;
static int g_overflow = 0;
static int failures = 0;

void alert_fire(alert_type_t type, uint32_t src_ip, uint32_t dst_ip,
                uint16_t sport, uint16_t dport, const char *detail) {
    if (g_nalerts >= MAX_ALERTS) {
        g_overflow++;
        return;
    }
    alert_rec_t *a = &g_alerts[g_nalerts++];
    a->type = type;
    a->src_ip = src_ip;
    a->dst_ip = dst_ip;
    a->sport = sport;
    a->dport = dport;
    snprintf(a->detail, sizeof(a->detail), "%s", detail ? detail : "");
}

static void reset_alerts(void) {
    g_nalerts = 0;
}

static void check(int cond, const char *name) {
    if (cond) {
        printf("ok   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static void put16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

static void put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static const uint8_t SRC_A[4] = {10, 0, 0, 1};
static const uint8_t SRC_B[4] = {10, 0, 0, 3};
static const uint8_t DST[4]   = {10, 0, 0, 2};

static uint32_t raw_ip(const uint8_t ip[4]) {
    uint32_t v;
    memcpy(&v, ip, sizeof(v));
    return v;
}

/* Ethernet (14) + IPv4 (20) + TCP (doff_words * 4) + payload. */
static int build_ip_tcp(uint8_t *b, const uint8_t *src, const uint8_t *dst,
                        uint16_t sport, uint16_t dport,
                        int doff_words, uint8_t flags,
                        const char *payload, int payload_len) {
    int tcp_hlen = doff_words * 4;
    int ip_len = 20 + tcp_hlen + payload_len;
    int frame = 14 + ip_len;

    memset(b, 0, (size_t)frame);
    b[12] = 0x08;
    b[13] = 0x00;                              /* ETH_P_IP */
    b[14] = 0x45;                              /* IPv4, IHL 5 */
    put16be(b + 16, (uint16_t)ip_len);         /* tot_len */
    put16be(b + 18, 0x1234);                   /* id */
    b[22] = 64;                                /* ttl */
    b[23] = 6;                                 /* IPPROTO_TCP */
    memcpy(b + 26, src, 4);
    memcpy(b + 30, dst, 4);

    uint8_t *t = b + 34;
    put16be(t + 0, sport);
    put16be(t + 2, dport);
    put32be(t + 4, 0x11223344u);
    t[12] = (uint8_t)((doff_words << 4) & 0xF0);
    t[13] = flags;
    put16be(t + 14, 65535);

    if (payload && payload_len > 0)
        memcpy(t + tcp_hlen, payload, (size_t)payload_len);
    return frame;
}

/* Ethernet (14) + IPv4 (20) + ICMP echo header (8). */
static int build_icmp(uint8_t *b, const uint8_t *src, const uint8_t *dst) {
    memset(b, 0, 42);
    b[12] = 0x08;
    b[13] = 0x00;
    b[14] = 0x45;
    put16be(b + 16, 28);                       /* 20 + 8 */
    b[22] = 64;
    b[23] = 1;                                 /* IPPROTO_ICMP */
    memcpy(b + 26, src, 4);
    memcpy(b + 30, dst, 4);
    b[34] = 8;                                 /* echo request */
    return 42;
}

static void expect_ignored(const uint8_t *p, int len, const char *name) {
    rules_init(1);
    reset_alerts();
    rules_check_packet(p, len);
    check(g_nalerts == 0, name);
}

static void test_syn_threshold(void) {
    uint8_t pkt[256], pkt_b[256];
    int n;

    rules_init(3);
    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_SYN, NULL, 0);
    check(n == 54, "SYN fixture is 54 bytes");
    rules_check_packet(pkt, n);
    rules_check_packet(pkt, n);
    check(g_nalerts == 0, "two SYNs do not alert at threshold 3");
    rules_check_packet(pkt, n);
    check(g_nalerts == 1, "third SYN alerts at threshold 3");
    check(g_alerts[0].type == ALERT_PORT_SCAN &&
          g_alerts[0].src_ip == raw_ip(SRC_A) &&
          g_alerts[0].dst_ip == raw_ip(DST) &&
          g_alerts[0].sport == 40000 && g_alerts[0].dport == 80 &&
          strcmp(g_alerts[0].detail, "SYN flood / port scan") == 0,
          "port-scan alert carries addresses, ports and detail");
    rules_check_packet(pkt, n);
    rules_check_packet(pkt, n);
    check(g_nalerts == 1, "counter was reset after alerting");
    rules_check_packet(pkt, n);
    check(g_nalerts == 2, "threshold reached again after reset");

    /* SYN+ACK, pure ACK and empty-flag packets are not SYNs */
    rules_init(2);
    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_SYN | F_ACK, NULL, 0);
    for (int i = 0; i < 5; i++) rules_check_packet(pkt, n);
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_ACK, NULL, 0);
    for (int i = 0; i < 5; i++) rules_check_packet(pkt, n);
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, 0, NULL, 0);
    for (int i = 0; i < 5; i++) rules_check_packet(pkt, n);
    check(g_nalerts == 0, "SYN+ACK, ACK and empty-flag packets do not count");

    /* Per-source tracking */
    rules_init(2);
    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_SYN, NULL, 0);
    int nb = build_ip_tcp(pkt_b, SRC_B, DST, 40001, 80, 5, F_SYN, NULL, 0);
    rules_check_packet(pkt, n);
    rules_check_packet(pkt_b, nb);
    check(g_nalerts == 0, "two sources with one SYN each stay below threshold");
    rules_check_packet(pkt, n);
    check(g_nalerts == 1 && g_alerts[0].src_ip == raw_ip(SRC_A),
          "second SYN from first source alerts");
    rules_check_packet(pkt_b, nb);
    check(g_nalerts == 2 && g_alerts[1].src_ip == raw_ip(SRC_B),
          "second SYN from second source alerts separately");

    rules_init(1);
    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_SYN, NULL, 0);
    rules_check_packet(pkt, n);
    check(g_nalerts == 1, "threshold 1 alerts on the first SYN");
}

static void test_http_nonstandard(void) {
    uint8_t pkt[512];
    const char *get  = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    const char *post = "POST /x HTTP/1.1\r\n\r\n";
    const char *resp = "HTTP/1.1 200 OK\r\n\r\n";
    int n;

    rules_init(100);
    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 50000, 8081, 5, F_ACK | F_PSH,
                     get, (int)strlen(get));
    rules_check_packet(pkt, n);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_SUSPICIOUS_PORT &&
          g_alerts[0].sport == 50000 && g_alerts[0].dport == 8081 &&
          strcmp(g_alerts[0].detail, "HTTP traffic on non-standard port") == 0,
          "GET to 8081 raises HTTP-on-non-standard-port alert");

    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 50000, 8082, 5, F_ACK | F_PSH,
                     post, (int)strlen(post));
    rules_check_packet(pkt, n);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_SUSPICIOUS_PORT &&
          g_alerts[0].dport == 8082, "POST to 8082 alerts");

    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 50000, 9000, 5, F_ACK | F_PSH,
                     resp, (int)strlen(resp));
    rules_check_packet(pkt, n);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_SUSPICIOUS_PORT &&
          g_alerts[0].dport == 9000, "HTTP response text to 9000 alerts");

    const uint16_t std_ports[] = {80, 443, 8080, 8443};
    for (size_t i = 0; i < sizeof(std_ports) / sizeof(std_ports[0]); i++) {
        char name[96];
        reset_alerts();
        n = build_ip_tcp(pkt, SRC_A, DST, 50000, std_ports[i], 5,
                         F_ACK | F_PSH, get, (int)strlen(get));
        rules_check_packet(pkt, n);
        snprintf(name, sizeof(name),
                 "GET to standard port %u does not alert", std_ports[i]);
        check(g_nalerts == 0, name);
    }

    /* payload_len must be greater than 4 */
    static const char *four[3] = {"GET ", "POST", "HTTP"};
    static const char *five[3] = {"GET x", "POST/", "HTTP/"};
    for (int i = 0; i < 3; i++) {
        char name[96];
        reset_alerts();
        n = build_ip_tcp(pkt, SRC_A, DST, 50000, 8081, 5, F_ACK | F_PSH,
                         four[i], 4);
        rules_check_packet(pkt, n);
        snprintf(name, sizeof(name),
                 "4-byte payload \"%s\" does not alert", four[i]);
        check(g_nalerts == 0, name);

        reset_alerts();
        n = build_ip_tcp(pkt, SRC_A, DST, 50000, 8081, 5, F_ACK | F_PSH,
                         five[i], 5);
        rules_check_packet(pkt, n);
        snprintf(name, sizeof(name), "5-byte payload \"%s\" alerts", five[i]);
        check(g_nalerts == 1 && g_alerts[0].type == ALERT_SUSPICIOUS_PORT, name);
    }

    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 50000, 8081, 5, F_ACK | F_PSH,
                     "NOPE / HTTP/1.1", 15);
    rules_check_packet(pkt, n);
    check(g_nalerts == 0, "non-HTTP payload does not alert");

    reset_alerts();
    n = build_ip_tcp(pkt, SRC_A, DST, 50000, 8081, 5, F_ACK | F_PSH,
                     "get / HTTP/1.1", 14);
    rules_check_packet(pkt, n);
    check(g_nalerts == 0, "method match is case-sensitive");
}

static void test_suspicious_ports(void) {
    static const uint16_t bad[] = {
        4444, 5555, 6666, 7777, 8888, 9999,
        1337, 31337, 12345, 27374, 54321
    };
    static const uint16_t good[] = {80, 443, 22, 53, 1, 65535};
    uint8_t pkt[128];

    rules_init(100);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char detail[80], name[96];
        uint16_t sport = (uint16_t)(41000 + i);
        reset_alerts();
        int n = build_ip_tcp(pkt, SRC_A, DST, sport, bad[i], 5, F_ACK, NULL, 0);
        rules_check_packet(pkt, n);
        snprintf(detail, sizeof(detail),
                 "Connection to known backdoor port %u", bad[i]);
        snprintf(name, sizeof(name),
                 "TCP to suspicious port %u alerts", bad[i]);
        check(g_nalerts == 1 && g_alerts[0].type == ALERT_SUSPICIOUS_PORT &&
              g_alerts[0].sport == sport && g_alerts[0].dport == bad[i] &&
              g_alerts[0].src_ip == raw_ip(SRC_A) &&
              g_alerts[0].dst_ip == raw_ip(DST) &&
              strcmp(g_alerts[0].detail, detail) == 0, name);
    }
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        char name[96];
        reset_alerts();
        int n = build_ip_tcp(pkt, SRC_A, DST, 42000, good[i], 5, F_ACK, NULL, 0);
        rules_check_packet(pkt, n);
        snprintf(name, sizeof(name),
                 "TCP to ordinary port %u does not alert", good[i]);
        check(g_nalerts == 0, name);
    }
}

static void test_icmp_flood(void) {
    uint8_t pkt[128], pkt_b[128], short7[128], short0[128];
    int n;

    rules_init(100);              /* SYN threshold must not affect ICMP */
    reset_alerts();
    n = build_icmp(pkt, SRC_A, DST);
    check(n == 42, "ICMP fixture is 42 bytes");
    for (int i = 0; i < ICMP_THRESHOLD - 1; i++) rules_check_packet(pkt, n);
    check(g_nalerts == 0, "49 ICMP echoes do not alert");
    rules_check_packet(pkt, n);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_ICMP_FLOOD &&
          g_alerts[0].src_ip == raw_ip(SRC_A) &&
          g_alerts[0].dst_ip == raw_ip(DST) &&
          g_alerts[0].sport == 0 && g_alerts[0].dport == 0 &&
          strcmp(g_alerts[0].detail, "ICMP flood detected") == 0,
          "50th ICMP echo alerts with flood detail");
    rules_check_packet(pkt, n);
    for (int i = 0; i < ICMP_THRESHOLD - 2; i++) rules_check_packet(pkt, n);
    check(g_nalerts == 1, "counter resets after ICMP alert");
    rules_check_packet(pkt, n);
    check(g_nalerts == 2, "second ICMP burst alerts again");

    /* ICMP shorter than the 8-byte header (self-consistent tot_len) */
    rules_init(100);
    reset_alerts();
    memcpy(short7, pkt, 42);
    put16be(short7 + 16, 27);     /* 20 + 7 */
    memcpy(short0, pkt, 42);
    put16be(short0 + 16, 20);     /* 20 + 0 */
    for (int i = 0; i < 20; i++) rules_check_packet(short7, 41);
    for (int i = 0; i < 20; i++) rules_check_packet(short0, 34);
    check(g_nalerts == 0, "truncated ICMP packets never alert");
    for (int i = 0; i < ICMP_THRESHOLD - 1; i++) rules_check_packet(pkt, n);
    check(g_nalerts == 0, "truncated ICMP did not increment the counter");
    rules_check_packet(pkt, n);
    check(g_nalerts == 1, "50th valid ICMP after truncated ones alerts");

    /* Per-source counters */
    rules_init(100);
    reset_alerts();
    int nb = build_icmp(pkt_b, SRC_B, DST);
    for (int i = 0; i < ICMP_THRESHOLD; i++) rules_check_packet(pkt, n);
    check(g_nalerts == 1, "source A flood alerts");
    for (int i = 0; i < ICMP_THRESHOLD - 1; i++) rules_check_packet(pkt_b, nb);
    check(g_nalerts == 1, "source B below threshold does not alert");
    rules_check_packet(pkt_b, nb);
    check(g_nalerts == 2 && g_alerts[1].src_ip == raw_ip(SRC_B),
          "source B alerts separately");
}

static void test_malformed_ip(void) {
    uint8_t good[128], pkt[128];
    int n = build_ip_tcp(good, SRC_A, DST, 40000, 4444, 5, F_SYN, NULL, 0);
    check(n == 54, "baseline fixture is 54 bytes");

    rules_init(1);
    reset_alerts();
    rules_check_packet(good, n);
    check(g_nalerts == 2 &&
          g_alerts[0].type == ALERT_PORT_SCAN &&
          g_alerts[1].type == ALERT_SUSPICIOUS_PORT,
          "baseline SYN to 4444 fires scan and port alerts");

    expect_ignored(NULL, 100, "NULL buffer ignored");
    expect_ignored(good, -1, "negative length ignored");
    expect_ignored(good, 0, "zero length ignored");
    expect_ignored(good, 13, "short ethernet frame ignored");
    expect_ignored(good, 33, "frame shorter than eth+ip ignored");

    memcpy(pkt, good, (size_t)n); pkt[12] = 0x08; pkt[13] = 0x06;
    expect_ignored(pkt, n, "ARP frame ignored");

    memcpy(pkt, good, (size_t)n); pkt[14] = 0x65;
    expect_ignored(pkt, n, "IP version 6 ignored");

    memcpy(pkt, good, (size_t)n); pkt[14] = 0x44;
    expect_ignored(pkt, n, "IP header length 4 ignored");

    memcpy(pkt, good, (size_t)n); pkt[14] = 0x40;
    expect_ignored(pkt, n, "IP header length 0 ignored");

    memcpy(pkt, good, (size_t)n); pkt[14] = 0x4F;
    expect_ignored(pkt, n, "IP header length 15 beyond capture ignored");

    memcpy(pkt, good, (size_t)n); put16be(pkt + 16, 19);
    expect_ignored(pkt, n, "tot_len smaller than IP header ignored");
    memcpy(pkt, good, (size_t)n); put16be(pkt + 16, 0);
    expect_ignored(pkt, n, "tot_len 0 ignored");
    memcpy(pkt, good, (size_t)n); put16be(pkt + 16, 39);
    expect_ignored(pkt, n, "tot_len leaving less than a TCP header ignored");

    memcpy(pkt, good, (size_t)n); put16be(pkt + 16, 100);
    expect_ignored(pkt, n, "tot_len larger than capture ignored");
    memcpy(pkt, good, (size_t)n); put16be(pkt + 16, 54);
    expect_ignored(pkt, n, "tot_len running past frame end ignored");

    /* Fragments (offset or MF) are ignored; DF-only is a normal packet */
    memcpy(pkt, good, (size_t)n); put16be(pkt + 20, 0x0001);
    expect_ignored(pkt, n, "non-first fragment (offset 1) ignored");
    memcpy(pkt, good, (size_t)n); put16be(pkt + 20, 0x1FFF);
    expect_ignored(pkt, n, "fragment with maximum offset ignored");
    memcpy(pkt, good, (size_t)n); put16be(pkt + 20, 0x2000);
    expect_ignored(pkt, n, "first fragment with MF ignored");
    memcpy(pkt, good, (size_t)n); put16be(pkt + 20, 0x4000);
    rules_init(1);
    reset_alerts();
    rules_check_packet(pkt, n);
    check(g_nalerts == 2, "DF-only packet is still inspected");

    /* Fragments do not consume the SYN counter */
    rules_init(2);
    reset_alerts();
    int n80 = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_SYN, NULL, 0);
    put16be(pkt + 20, 0x2000);
    for (int i = 0; i < 5; i++) rules_check_packet(pkt, n80);
    check(g_nalerts == 0, "fragmented SYNs do not alert");
    put16be(pkt + 20, 0x0001);
    for (int i = 0; i < 5; i++) rules_check_packet(pkt, n80);
    check(g_nalerts == 0, "non-first fragments do not alert");
    put16be(pkt + 20, 0);
    rules_check_packet(pkt, n80);
    check(g_nalerts == 0, "real SYNs after fragments stay below threshold");
    rules_check_packet(pkt, n80);
    check(g_nalerts == 1, "second real SYN alerts: fragments were not counted");

    /* Ethernet padding after tot_len is tolerated and not parsed */
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_SYN, NULL, 0);
    memset(pkt + n, 0, 6);
    rules_init(1);
    reset_alerts();
    rules_check_packet(pkt, n + 6);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_PORT_SCAN,
          "padding beyond tot_len is tolerated");

    /* IPv4 options: IHL 6 (24-byte header), TCP starts at offset 38 */
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 80, 5, F_SYN, NULL, 0);
    memmove(pkt + 38, pkt + 34, 20);
    memset(pkt + 34, 0, 4);
    pkt[14] = 0x46;
    put16be(pkt + 16, 44);
    rules_init(1);
    reset_alerts();
    rules_check_packet(pkt, n + 4);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_PORT_SCAN &&
          g_alerts[0].sport == 40000 && g_alerts[0].dport == 80,
          "packet with 4 bytes of IPv4 options is parsed at the right offset");
}

static void test_malformed_tcp(void) {
    uint8_t good[512], pkt[512];
    int n = build_ip_tcp(good, SRC_A, DST, 40000, 4444, 5, F_SYN, NULL, 0);

    /* Every frame length from eth+ip to eth+ip+19 (short TCP header) */
    int bad_cut = 0;
    for (int cut = 34; cut < 54; cut++) {
        memcpy(pkt, good, (size_t)cut);
        put16be(pkt + 16, (uint16_t)(cut - 14));   /* self-consistent IP len */
        rules_init(1);
        reset_alerts();
        rules_check_packet(pkt, cut);
        if (g_nalerts != 0) {
            char name[80];
            snprintf(name, sizeof(name),
                     "TCP header cut at %d bytes was not ignored", cut - 34);
            check(0, name);
            bad_cut = 1;
        }
    }
    check(!bad_cut, "TCP headers shorter than 20 bytes are all ignored");

    /* Data offset 0 and 4 */
    memcpy(pkt, good, (size_t)n); pkt[34 + 12] = 0x00;
    expect_ignored(pkt, n, "TCP data offset 0 ignored");
    memcpy(pkt, good, (size_t)n); pkt[34 + 12] = 0x40;
    expect_ignored(pkt, n, "TCP data offset 4 ignored");

    /* Data offset claims more bytes than the IP payload holds */
    memcpy(pkt, good, (size_t)n); pkt[34 + 12] = 0x60;
    expect_ignored(pkt, n, "TCP data offset 6 past 20-byte payload ignored");
    memcpy(pkt, good, (size_t)n); pkt[34 + 12] = 0x70;
    expect_ignored(pkt, n, "TCP data offset 7 past 20-byte payload ignored");

    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 8081, 5, F_ACK | F_PSH, "GET /", 5);
    pkt[34 + 12] = 0x60;      /* doff 6 -> 24-byte header, 1 byte left */
    rules_init(100);
    reset_alerts();
    rules_check_packet(pkt, n);
    check(g_nalerts == 0, "doff 6 leaves 1 payload byte, below HTTP signature");
    pkt[34 + 12] = 0x70;      /* doff 7 -> 28 > 25 -> ignored */
    reset_alerts();
    rules_check_packet(pkt, n);
    check(g_nalerts == 0, "doff 7 beyond 25-byte L4 payload ignored");

    /* TCP options are skipped before payload matching */
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 8081, 8, F_ACK | F_PSH,
                     "GET /x HTTP/1.1\r\n", 17);
    rules_init(100);
    reset_alerts();
    rules_check_packet(pkt, n);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_SUSPICIOUS_PORT &&
          strcmp(g_alerts[0].detail,
                 "HTTP traffic on non-standard port") == 0,
          "HTTP payload after 12 bytes of TCP options is detected");

    pkt[34 + 13] = F_SYN;
    rules_init(1);
    reset_alerts();
    rules_check_packet(pkt, n);
    check(g_nalerts == 2 &&
          g_alerts[0].type == ALERT_PORT_SCAN &&
          g_alerts[1].type == ALERT_SUSPICIOUS_PORT,
          "SYN flag in a packet with TCP options is recognized");

    /* Bytes beyond IP tot_len are not inspected as payload */
    const char *get = "GET /x HTTP/1.1\r\n";
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 8081, 5, F_ACK | F_PSH,
                     get, (int)strlen(get));
    rules_init(100);
    reset_alerts();
    rules_check_packet(pkt, n);
    check(g_nalerts == 1, "baseline GET payload to 8081 alerts");
    reset_alerts();
    put16be(pkt + 16, 40);    /* IP length excludes the HTTP payload */
    rules_check_packet(pkt, n);
    check(g_nalerts == 0,
          "bytes beyond IP tot_len are not inspected as payload");

    /* Ethernet padding containing an HTTP request must not count */
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 8081, 5, F_SYN, NULL, 0);
    memcpy(pkt + n, "GET /x", 6);
    rules_init(1);
    reset_alerts();
    rules_check_packet(pkt, n + 6);
    check(g_nalerts == 1 && g_alerts[0].type == ALERT_PORT_SCAN,
          "HTTP-looking padding after tot_len does not trigger HTTP rule");

    /* UDP and unknown protocols are not processed by TCP rules */
    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 4444, 5, F_ACK, NULL, 0);
    pkt[23] = 17;             /* UDP */
    expect_ignored(pkt, n, "UDP to suspicious port 4444 is not matched");

    memcpy(pkt, good, (size_t)n);
    pkt[23] = 99;             /* unknown protocol */
    expect_ignored(pkt, n, "unknown IP protocol ignored");

    n = build_ip_tcp(pkt, SRC_A, DST, 40000, 53, 5, F_ACK, NULL, 0);
    pkt[23] = 17;             /* UDP */
    put16be(pkt + 16, 24);    /* 20-byte IP + 4-byte UDP stub */
    rules_init(1);
    reset_alerts();
    rules_check_packet(pkt, 14 + 24);
    check(g_nalerts == 0, "truncated UDP datagram ignored safely");
}

int main(void) {
    test_syn_threshold();
    test_http_nonstandard();
    test_suspicious_ports();
    test_icmp_flood();
    test_malformed_ip();
    test_malformed_tcp();
    check(g_overflow == 0, "alert capture buffer never overflowed");
    printf("%s: %d failure(s)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
