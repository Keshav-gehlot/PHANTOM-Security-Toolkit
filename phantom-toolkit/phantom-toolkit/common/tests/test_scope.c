/* test_scope.c — unit tests for the shared authorised-scope guardrail.
 * Portable: builds with the Linux toolchain in CI and with MinGW on Windows. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../scope.h"

static int failures = 0;

static void check(int cond, const char *name) {
    if (cond) {
        printf("ok   %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static uint32_t ip_of(const char *s) {
    uint32_t ip = 0xDEADBEEFu;
    if (scope_parse_ip(s, &ip) != 0) {
        printf("FAIL could not parse test address %s\n", s);
        failures++;
    }
    return ip;
}

static int write_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (!fp) return -1;
    fputs(content, fp);
    fclose(fp);
    return 0;
}

int main(void) {
    uint32_t ip = 0;
    scope_range_t r;

    /* --- address parsing --- */
    check(scope_parse_ip("127.0.0.1", &ip) == 0 && ip == 0x7F000001u, "parse 127.0.0.1");
    check(scope_parse_ip("0.0.0.0", &ip) == 0 && ip == 0, "parse 0.0.0.0");
    check(scope_parse_ip("255.255.255.255", &ip) == 0 && ip == 0xFFFFFFFFu, "parse 255.255.255.255");
    check(scope_parse_ip("", &ip) != 0, "reject empty address");
    check(scope_parse_ip("1.2.3", &ip) != 0, "reject short address");
    check(scope_parse_ip("1.2.3.4.5", &ip) != 0, "reject long address");
    check(scope_parse_ip("256.1.1.1", &ip) != 0, "reject octet > 255");
    check(scope_parse_ip("01.2.3.4", &ip) != 0, "reject leading zero");
    check(scope_parse_ip("1.2.3.-1", &ip) != 0, "reject negative octet");
    check(scope_parse_ip("1.2.3.4 ", &ip) != 0, "reject trailing space");
    check(scope_parse_ip("a.b.c.d", &ip) != 0, "reject letters");

    /* --- CIDR parsing --- */
    check(scope_parse_range("10.0.0.0/8", &r) == 0 &&
          r.network == 0x0A000000u && r.mask == 0xFF000000u && r.prefix == 8,
          "parse 10.0.0.0/8");
    check(scope_parse_range("192.168.1.5/24", &r) == 0 &&
          r.network == 0xC0A80100u && r.prefix == 24,
          "normalise host bits in 192.168.1.5/24");
    check(scope_parse_range("127.0.0.1", &r) == 0 &&
          r.network == 0x7F000001u && r.mask == 0xFFFFFFFFu && r.prefix == 32,
          "bare address becomes /32");
    check(scope_parse_range("0.0.0.0/0", &r) == 0 &&
          r.network == 0 && r.mask == 0 && r.prefix == 0,
          "parse 0.0.0.0/0");
    check(scope_parse_range("10.0.0.0/33", &r) != 0, "reject prefix 33");
    check(scope_parse_range("10.0.0.0/", &r) != 0, "reject empty prefix");
    check(scope_parse_range("10.0.0.0/8x", &r) != 0, "reject junk after prefix");
    check(scope_parse_range("10.0.0.0/ 8", &r) != 0, "reject space in prefix");
    check(scope_parse_range("/8", &r) != 0, "reject missing address");
    check(scope_parse_range("", &r) != 0, "reject empty range");

    /* --- non-public classification --- */
    check(scope_is_non_public(ip_of("127.0.0.1")), "127/8 is non-public");
    check(scope_is_non_public(ip_of("10.1.2.3")), "10/8 is non-public");
    check(scope_is_non_public(ip_of("172.16.0.1")), "172.16/12 is non-public");
    check(scope_is_non_public(ip_of("172.31.255.255")), "172.31/16 is non-public");
    check(!scope_is_non_public(ip_of("172.32.0.1")), "172.32/16 is public");
    check(scope_is_non_public(ip_of("192.168.1.1")), "192.168/16 is non-public");
    check(scope_is_non_public(ip_of("169.254.1.1")), "169.254/16 is non-public");
    check(scope_is_non_public(ip_of("100.64.0.1")), "100.64/10 is non-public");
    check(scope_is_non_public(ip_of("100.127.255.255")), "100.127.255.255 is non-public");
    check(!scope_is_non_public(ip_of("100.128.0.1")), "100.128.0.1 is public");
    check(!scope_is_non_public(ip_of("8.8.8.8")), "8.8.8.8 is public");
    check(!scope_is_non_public(ip_of("203.0.113.1")), "203.0.113.1 is public");

    /* --- default policy --- */
    scope_policy_t p;
    char reason[SCOPE_MSG_LEN];
    scope_policy_init(&p);
    check(!p.from_file && p.count == 0, "default policy has no file");
    check(scope_target_allowed(&p, ip_of("127.0.0.1"), 0, reason, sizeof(reason)) == 1,
          "default allows loopback");
    check(scope_target_allowed(&p, ip_of("10.1.2.3"), 0, reason, sizeof(reason)) == 1,
          "default allows RFC1918");
    check(scope_target_allowed(&p, ip_of("8.8.8.8"), 0, reason, sizeof(reason)) == 0 &&
          strstr(reason, "authorised-scope") != NULL,
          "default refuses public without authorisation");
    check(scope_target_allowed(&p, ip_of("8.8.8.8"), 1, reason, sizeof(reason)) == 1,
          "default allows public with authorisation");
    check(scope_target_allowed(&p, ip_of("224.0.0.1"), 1, reason, sizeof(reason)) == 0,
          "multicast is never a target");
    check(scope_target_allowed(&p, ip_of("0.0.0.1"), 1, reason, sizeof(reason)) == 0,
          "0/8 is never a target");
    check(scope_target_allowed(&p, ip_of("255.255.255.255"), 1, reason, sizeof(reason)) == 0,
          "broadcast is never a target");

    /* --- scope file --- */
    const char *tmpdir = getenv("TMPDIR");
    if (!tmpdir || !tmpdir[0]) tmpdir = getenv("TEMP");
    if (!tmpdir || !tmpdir[0]) tmpdir = getenv("TMP");
    if (!tmpdir || !tmpdir[0]) tmpdir = ".";
    char path[512];
    snprintf(path, sizeof(path), "%s/phantom_scope_test.txt", tmpdir);

    check(write_file(path,
                     "# lab scope\n"
                     "127.0.0.0/8\n"
                     "\n"
                     "10.0.0.0/8   # private\n") == 0,
          "write scope file");
    check(scope_load_file(&p, path, reason, sizeof(reason)) == 0,
          "load scope file");
    check(p.from_file && p.count == 2, "scope file has two ranges");
    check(strstr(p.source, "phantom_scope_test.txt") != NULL, "scope source recorded");
    check(scope_target_allowed(&p, ip_of("127.0.0.1"), 0, reason, sizeof(reason)) == 1,
          "scope file allows listed loopback");
    check(scope_target_allowed(&p, ip_of("10.5.5.5"), 0, reason, sizeof(reason)) == 1,
          "scope file allows listed private range");
    check(scope_target_allowed(&p, ip_of("192.168.1.1"), 0, reason, sizeof(reason)) == 0 &&
          strstr(reason, "not in scope file") != NULL,
          "scope file refuses unlisted private range");

    check(write_file(path, "203.0.113.0/24\n") == 0, "write public scope file");
    check(scope_load_file(&p, path, reason, sizeof(reason)) == 0, "load public scope file");
    check(scope_target_allowed(&p, ip_of("203.0.113.10"), 0, reason, sizeof(reason)) == 0 &&
          strstr(reason, "authorised-scope") != NULL,
          "public range in file still needs authorisation");
    check(scope_target_allowed(&p, ip_of("203.0.113.10"), 1, reason, sizeof(reason)) == 1,
          "public range in file allowed with authorisation");

    check(write_file(path, "# only a comment\n") == 0, "write empty scope file");
    check(scope_load_file(&p, path, reason, sizeof(reason)) != 0 &&
          strstr(reason, "no entries") != NULL,
          "empty scope file refused");

    check(write_file(path, "127.0.0.0/33\n") == 0, "write invalid scope file");
    check(scope_load_file(&p, path, reason, sizeof(reason)) != 0 &&
          strstr(reason, "invalid scope entry") != NULL,
          "invalid scope entry refused");

    remove(path);
    check(scope_load_file(&p, path, reason, sizeof(reason)) != 0 &&
          strstr(reason, "cannot open") != NULL,
          "missing scope file refused");

    printf("%s: %d failure(s)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
