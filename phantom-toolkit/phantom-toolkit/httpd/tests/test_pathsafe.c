/* Unit tests for resolve_static_path() / url_decode_path(). Exit code 0 = pass. */
#define _XOPEN_SOURCE 700
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../include/pathsafe.h"

static int failures = 0, checks = 0;
#define EXPECT(cond, msg) do { checks++; if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, msg); } } while (0)

static void write_file(const char *p, const char *s) {
    FILE *f = fopen(p, "w"); if (!f) { perror(p); exit(2); } fputs(s, f); fclose(f);
}

int main(void) {
    char base[] = "/tmp/pathsafe-XXXXXX";
    if (!mkdtemp(base)) { perror("mkdtemp"); return 2; }
    char root[PATH_MAX], sib[PATH_MAX], p[PATH_MAX], out[PATH_MAX];
    snprintf(root, sizeof root, "%s/www", base);
    snprintf(sib,  sizeof sib,  "%s/www-secret", base);   /* sibling sharing the prefix */
    mkdir(root, 0700); mkdir(sib, 0700);
    snprintf(p, sizeof p, "%s/index.html", root);     write_file(p, "ok");
    snprintf(p, sizeof p, "%s/sub", root);            mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/sub/a b.txt", root);    write_file(p, "space");
    snprintf(p, sizeof p, "%s/key.txt", sib);         write_file(p, "secret");
    snprintf(p, sizeof p, "%s/secret.txt", base);     write_file(p, "secret");
    snprintf(p, sizeof p, "%s/escape", root);         symlink(base, p);       /* dir symlink out */
    snprintf(p, sizeof p, "%s/leak.txt", root);
    char tgt[PATH_MAX]; snprintf(tgt, sizeof tgt, "%s/secret.txt", base); symlink(tgt, p);
    snprintf(p, sizeof p, "%s/inner-link", root);
    snprintf(tgt, sizeof tgt, "%s/index.html", root); symlink(tgt, p);       /* symlink inside: allowed */

    /* allowed */
    EXPECT(resolve_static_path(root, "/index.html", out, sizeof out) == PATH_OK, "plain file");
    EXPECT(strstr(out, "/www/index.html") != NULL, "canonical output");
    EXPECT(resolve_static_path(root, "/", out, sizeof out) == PATH_OK, "root dir itself");
    EXPECT(resolve_static_path(root, "/sub/a%20b.txt", out, sizeof out) == PATH_OK, "percent-encoded space");
    EXPECT(resolve_static_path(root, "/inner-link", out, sizeof out) == PATH_OK, "symlink staying inside root");
    EXPECT(resolve_static_path(root, "/a..b", out, sizeof out) == PATH_NOTFOUND, "'..' inside a name is not a traversal");

    /* traversal and malformed */
    EXPECT(resolve_static_path(root, "/../secret.txt", out, sizeof out) == PATH_BAD, "dotdot");
    EXPECT(resolve_static_path(root, "/sub/../../secret.txt", out, sizeof out) == PATH_BAD, "nested dotdot");
    EXPECT(resolve_static_path(root, "/%2e%2e/secret.txt", out, sizeof out) == PATH_BAD, "encoded dotdot");
    EXPECT(resolve_static_path(root, "/%2E%2e/secret.txt", out, sizeof out) == PATH_BAD, "mixed-case encoded dotdot");
    EXPECT(resolve_static_path(root, "/..%2fsecret.txt", out, sizeof out) == PATH_BAD, "encoded slash after dotdot");
    EXPECT(resolve_static_path(root, "/./index.html", out, sizeof out) == PATH_BAD, "dot segment");
    EXPECT(resolve_static_path(root, "-secret/key.txt", out, sizeof out) == PATH_BAD, "no leading slash (sibling prefix escape)");
    EXPECT(resolve_static_path(root, "index.html", out, sizeof out) == PATH_BAD, "no leading slash");
    EXPECT(resolve_static_path(root, "/..\\secret.txt", out, sizeof out) == PATH_BAD, "backslash");
    EXPECT(resolve_static_path(root, "/index.html%00.png", out, sizeof out) == PATH_BAD, "encoded NUL");
    EXPECT(resolve_static_path(root, "/%zz", out, sizeof out) == PATH_BAD, "bad escape");
    EXPECT(resolve_static_path(root, "/%4", out, sizeof out) == PATH_BAD, "truncated escape");

    /* symlink escapes */
    EXPECT(resolve_static_path(root, "/leak.txt", out, sizeof out) == PATH_FORBIDDEN, "file symlink out of root");
    EXPECT(resolve_static_path(root, "/escape/secret.txt", out, sizeof out) == PATH_FORBIDDEN, "dir symlink out of root");
    EXPECT(resolve_static_path(root, "/escape/www-secret/key.txt", out, sizeof out) == PATH_FORBIDDEN, "dir symlink into sibling");

    /* missing, truncation, small buffer */
    EXPECT(resolve_static_path(root, "/nope.html", out, sizeof out) == PATH_NOTFOUND, "missing file");
    char longp[PATH_MAX + 64]; longp[0] = '/'; memset(longp + 1, 'a', sizeof longp - 2); longp[sizeof longp - 1] = '\0';
    int r = resolve_static_path(root, longp, out, sizeof out);
    EXPECT(r == PATH_BAD || r == PATH_TOOLONG, "over-long path rejected, not truncated");
    char tiny[8];
    EXPECT(resolve_static_path(root, "/index.html", tiny, sizeof tiny) == PATH_TOOLONG, "output buffer too small");
    EXPECT(resolve_static_path("/definitely/not/here", "/x", out, sizeof out) == PATH_NOTFOUND, "missing root");

    char d[16];
    EXPECT(url_decode_path("/a%41", d, sizeof d) == 0 && strcmp(d, "/aA") == 0, "decode");
    EXPECT(url_decode_path("/aaaaaaaaaaaaaaaaaaaa", d, sizeof d) == -1, "decode overflow");

    char cmd[PATH_MAX + 16]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", base); (void)!system(cmd);
    printf("test_pathsafe: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
