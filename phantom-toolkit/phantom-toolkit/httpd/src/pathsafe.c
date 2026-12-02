/* pathsafe.c — safe mapping of request paths onto the document root */
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/pathsafe.h"

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int url_decode_path(const char *in, char *out, size_t outlen) {
    size_t o = 0;
    for (size_t i = 0; in[i]; i++) {
        char c = in[i];
        if (c == '%') {
            int hi = hexval(in[i + 1]), lo = hi < 0 ? -1 : hexval(in[i + 2]);
            if (hi < 0 || lo < 0) return -1;
            c = (char)(hi * 16 + lo);
            if (c == '\0') return -1;
            i += 2;
        }
        if (o + 1 >= outlen) return -1;
        out[o++] = c;
    }
    out[o] = '\0';
    return 0;
}

static int bad_segment(const char *p) {
    /* p points at a segment start (just after '/') */
    if (p[0] == '.' && (p[1] == '/' || p[1] == '\0')) return 1;
    if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) return 1;
    return 0;
}

int resolve_static_path(const char *root, const char *path, char *out, size_t outlen) {
    char decoded[PATH_MAX];
    if (!root || !path || !out || outlen == 0) return PATH_BAD;
    if (url_decode_path(path, decoded, sizeof(decoded)) != 0) return PATH_BAD;
    if (decoded[0] != '/') return PATH_BAD;
    if (strchr(decoded, '\\')) return PATH_BAD;
    for (const char *s = decoded; (s = strchr(s, '/')) != NULL; s++)
        if (bad_segment(s + 1)) return PATH_BAD;

    char rroot[PATH_MAX];
    if (!realpath(root, rroot)) return PATH_NOTFOUND;

    char joined[PATH_MAX];
    int n = snprintf(joined, sizeof(joined), "%s%s", rroot, decoded);
    if (n < 0 || (size_t)n >= sizeof(joined)) return PATH_TOOLONG;

    char real[PATH_MAX];
    if (!realpath(joined, real)) return errno == ENAMETOOLONG ? PATH_TOOLONG : PATH_NOTFOUND;

    size_t rl = strlen(rroot);
    int inside = strncmp(real, rroot, rl) == 0 &&
                 (real[rl] == '\0' || real[rl] == '/' || (rl == 1 && rroot[0] == '/'));
    if (!inside) return PATH_FORBIDDEN;

    if (strlen(real) + 1 > outlen) return PATH_TOOLONG;
    memcpy(out, real, strlen(real) + 1);
    return PATH_OK;
}
