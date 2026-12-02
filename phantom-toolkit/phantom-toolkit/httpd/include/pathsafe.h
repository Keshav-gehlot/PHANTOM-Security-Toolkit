#ifndef PATHSAFE_H
#define PATHSAFE_H
#include <stddef.h>

/* Result codes for resolve_static_path(). */
enum {
    PATH_OK        = 0,
    PATH_BAD       = -1, /* malformed request path (400) */
    PATH_FORBIDDEN = -2, /* resolves outside the document root (403) */
    PATH_NOTFOUND  = -3, /* does not exist (404) */
    PATH_TOOLONG   = -4  /* would not fit in the output buffer (414-style; sent as 400) */
};

/* Decode %XX escapes in place-safe fashion into out. Returns 0, or -1 on a bad
 * escape, an encoded NUL, or overflow. '+' is left as is (it is only special in queries). */
int url_decode_path(const char *in, char *out, size_t outlen);

/* Map a request path onto a file under root.
 * - path must start with '/', contain no NUL/backslash, and no "." or ".." segment
 *   (checked after percent-decoding, so %2e%2e is caught);
 * - the joined path must fit (no silent truncation);
 * - the result is canonicalised with realpath() and must stay inside the
 *   canonical root, so symlinks cannot escape it.
 * On PATH_OK, out holds the canonical absolute file path. */
int resolve_static_path(const char *root, const char *path, char *out, size_t outlen);

#endif
