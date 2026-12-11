/* Unit tests for parse_content_length(). Exit code 0 = pass. */
#include <stdio.h>
#include "../include/httpd.h"

static int failures = 0, checks = 0;
static void ok(const char *s, long long want) {
    long long v = -7; checks++;
    if (parse_content_length(s, &v) != 0 || v != want) {
        failures++; fprintf(stderr, "FAIL accept \"%s\": got rc/value %lld, want %lld\n", s, v, want);
    }
}
static void bad(const char *s) {
    long long v; checks++;
    if (parse_content_length(s, &v) == 0) {
        failures++; fprintf(stderr, "FAIL reject \"%s\": accepted as %lld\n", s, v);
    }
}

int main(void) {
    ok("0", 0); ok("5", 5); ok(" 42 ", 42); ok("\t10", 10); ok("0007", 7);
    ok("10485760", 10485760); ok("9223372036854775807", 9223372036854775807LL);
    bad(""); bad(" "); bad("-1"); bad("+5"); bad("abc"); bad("10abc"); bad("1 0");
    bad("1,5"); bad("0x10"); bad("1e3"); bad("9223372036854775808"); bad("99999999999999999999");
    printf("test_parser: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
