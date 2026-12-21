/* scope.c — authorised-scope guardrails shared by phantom-scan and phantom-arp. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "scope.h"

void scope_policy_init(scope_policy_t *policy) {
    memset(policy, 0, sizeof(*policy));
}

int scope_parse_ip(const char *spec, uint32_t *out) {
    if (!spec || !out) return -1;
    const char *s = spec;
    uint32_t ip = 0;

    for (int part = 0; part < 4; part++) {
        if (*s < '0' || *s > '9') return -1;
        int val = 0;
        int digits = 0;
        while (*s >= '0' && *s <= '9') {
            if (digits == 3) return -1;
            val = val * 10 + (*s - '0');
            digits++;
            s++;
        }
        if (val > 255) return -1;
        if (digits > 1 && s[-digits] == '0') return -1;  /* no leading zeros */
        ip = (ip << 8) | (uint32_t)val;
        if (part < 3) {
            if (*s != '.') return -1;
            s++;
        }
    }
    if (*s != '\0') return -1;
    *out = ip;
    return 0;
}

int scope_parse_range(const char *spec, scope_range_t *out) {
    if (!spec || !out) return -1;
    char buf[64];
    size_t len = strlen(spec);
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, spec, len + 1);

    int prefix = 32;
    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        const char *ps = slash + 1;
        if (*ps == '\0' || strlen(ps) > 2) return -1;
        for (const char *q = ps; *q; q++)
            if (*q < '0' || *q > '9') return -1;
        prefix = atoi(ps);
        if (prefix < 0 || prefix > 32) return -1;
    }

    uint32_t ip;
    if (scope_parse_ip(buf, &ip) != 0) return -1;

    uint32_t mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));
    out->network = ip & mask;
    out->mask    = mask;
    out->prefix  = prefix;
    return 0;
}

int scope_load_file(scope_policy_t *policy, const char *path,
                    char *err, size_t errlen) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (err && errlen) snprintf(err, errlen, "cannot open scope file: %s", path);
        return -1;
    }

    scope_policy_init(policy);
    policy->from_file = 1;
    {
        size_t plen = strlen(path);
        if (plen >= sizeof(policy->source)) plen = sizeof(policy->source) - 1;
        memcpy(policy->source, path, plen);
        policy->source[plen] = '\0';
    }

    char line[512];
    int lineno = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(fp)) {
            if (err && errlen)
                snprintf(err, errlen, "%s:%d: line too long", path, lineno);
            fclose(fp);
            return -1;
        }

        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';

        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        size_t n = strlen(s);
        while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                         s[n - 1] == '\r' || s[n - 1] == '\n'))
            s[--n] = '\0';
        if (n == 0) continue;

        if (policy->count >= SCOPE_MAX_RANGES) {
            if (err && errlen)
                snprintf(err, errlen, "%s:%d: too many ranges (max %d)",
                         path, lineno, SCOPE_MAX_RANGES);
            fclose(fp);
            return -1;
        }
        if (scope_parse_range(s, &policy->ranges[policy->count]) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "%s:%d: invalid scope entry '%s'",
                         path, lineno, s);
            fclose(fp);
            return -1;
        }
        policy->count++;
    }

    if (ferror(fp)) {
        if (err && errlen) snprintf(err, errlen, "error reading scope file: %s", path);
        fclose(fp);
        return -1;
    }
    fclose(fp);

    if (policy->count == 0) {
        if (err && errlen) snprintf(err, errlen, "scope file has no entries: %s", path);
        return -1;
    }
    return 0;
}

int scope_is_non_public(uint32_t ip) {
    /* 127.0.0.0/8 loopback */
    if ((ip & 0xFF000000u) == 0x7F000000u) return 1;
    /* 10.0.0.0/8 */
    if ((ip & 0xFF000000u) == 0x0A000000u) return 1;
    /* 172.16.0.0/12 */
    if ((ip & 0xFFF00000u) == 0xAC100000u) return 1;
    /* 192.168.0.0/16 */
    if ((ip & 0xFFFF0000u) == 0xC0A80000u) return 1;
    /* 169.254.0.0/16 link-local */
    if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return 1;
    /* 100.64.0.0/10 carrier-grade NAT */
    if ((ip & 0xFFC00000u) == 0x64400000u) return 1;
    return 0;
}

int scope_target_allowed(const scope_policy_t *policy, uint32_t ip,
                         int authorised_scope, char *reason, size_t reasonlen) {
    if (reason && reasonlen) reason[0] = '\0';

    /* 0.0.0.0/8, multicast 224.0.0.0/4 and reserved 240.0.0.0/4 are never targets. */
    if ((ip >> 24) == 0 ||
        (ip & 0xF0000000u) == 0xE0000000u ||
        (ip & 0xF0000000u) == 0xF0000000u) {
        if (reason && reasonlen) snprintf(reason, reasonlen, "not a unicast host address");
        return 0;
    }

    if (policy->from_file) {
        int found = 0;
        for (int i = 0; i < policy->count; i++) {
            const scope_range_t *r = &policy->ranges[i];
            if ((ip & r->mask) == r->network) { found = 1; break; }
        }
        if (!found) {
            if (reason && reasonlen)
                snprintf(reason, reasonlen, "not in scope file %s", policy->source);
            return 0;
        }
    }

    if (!scope_is_non_public(ip) && !authorised_scope) {
        if (reason && reasonlen)
            snprintf(reason, reasonlen,
                     "public address refused; pass --authorised-scope only with written permission");
        return 0;
    }
    return 1;
}

void scope_describe(const scope_policy_t *policy, char *out, size_t outlen) {
    if (policy->from_file) {
        snprintf(out, outlen, "file %s (%d range%s)", policy->source,
                 policy->count, policy->count == 1 ? "" : "s");
    } else {
        snprintf(out, outlen,
                 "default (loopback, RFC1918, link-local and CGNAT only)");
    }
}

void scope_ip_str(uint32_t ip, char *out, size_t outlen) {
    snprintf(out, outlen, "%u.%u.%u.%u",
             (ip >> 24) & 0xFFu, (ip >> 16) & 0xFFu,
             (ip >> 8) & 0xFFu, ip & 0xFFu);
}
