/*
 * scope.h — authorised-scope guardrails shared by phantom-scan and phantom-arp.
 *
 * The tools only scan/spoof targets that are inside an explicit scope:
 *   - by default, loopback / RFC1918 / link-local / CGNAT addresses only;
 *   - with --scope FILE, only CIDRs listed in that file;
 *   - public addresses additionally need --authorised-scope.
 *
 * Addresses are passed to the API in host byte order (IPv4).
 */
#ifndef PHANTOM_SCOPE_H
#define PHANTOM_SCOPE_H

#include <stddef.h>
#include <stdint.h>

#define SCOPE_MAX_RANGES 64
#define SCOPE_MSG_LEN    192
#define SCOPE_SOURCE_LEN 260

typedef struct {
    uint32_t network;   /* network address, host byte order */
    uint32_t mask;      /* netmask, host byte order */
    int      prefix;    /* 0..32 */
} scope_range_t;

typedef struct {
    scope_range_t ranges[SCOPE_MAX_RANGES];
    int           count;
    int           from_file;   /* 1 when --scope FILE was loaded */
    char          source[SCOPE_SOURCE_LEN];
} scope_policy_t;

/* Reset to the default policy (no file: non-public ranges only). */
void scope_policy_init(scope_policy_t *policy);

/* Parse "a.b.c.d" (strict dotted quad). Returns 0 on success, -1 on error. */
int scope_parse_ip(const char *spec, uint32_t *out);

/* Parse "a.b.c.d" or "a.b.c.d/prefix". Returns 0 on success, -1 on error. */
int scope_parse_range(const char *spec, scope_range_t *out);

/*
 * Load a CIDR scope file (one IP or CIDR per line, '#' comments and blank
 * lines ignored). Returns 0 on success. On failure returns -1 and writes a
 * message into err.
 */
int scope_load_file(scope_policy_t *policy, const char *path,
                    char *err, size_t errlen);

/* 1 when ip is loopback, RFC1918, link-local or CGNAT; 0 otherwise. */
int scope_is_non_public(uint32_t ip);

/*
 * Decide whether ip may be targeted. Returns 1 when allowed (reason empty)
 * or 0 when refused (reason explains why). authorised_scope is the value of
 * the --authorised-scope flag.
 */
int scope_target_allowed(const scope_policy_t *policy, uint32_t ip,
                         int authorised_scope, char *reason, size_t reasonlen);

/* Human-readable description of the active policy (for the per-run log). */
void scope_describe(const scope_policy_t *policy, char *out, size_t outlen);

/* Format a host-order IPv4 address. */
void scope_ip_str(uint32_t ip, char *out, size_t outlen);

#endif /* PHANTOM_SCOPE_H */
