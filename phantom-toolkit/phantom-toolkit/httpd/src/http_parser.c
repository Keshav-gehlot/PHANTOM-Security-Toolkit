/* http_parser.c — HTTP/1.1 request parser with request limits */
#define _POSIX_C_SOURCE 200112L
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "../include/httpd.h"

enum { RL_CLOSED = -1, RL_TIMEOUT = -2, RL_TOOLONG = -3 };

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait until fd is readable or the absolute deadline passes. 1 = readable, 0 = timeout, -1 = error. */
static int wait_readable(int fd, long long deadline) {
    for (;;) {
        long long left = deadline - now_ms();
        if (left <= 0) return 0;
        struct pollfd p = { fd, POLLIN, 0 };
        int r = poll(&p, 1, left > 60000 ? 60000 : (int)left);
        if (r > 0) return 1;
        if (r < 0 && errno != EINTR) return -1;
    }
}

/* Read one CRLF-terminated line. The deadline covers the whole request head, so a
 * client that trickles one byte at a time (slowloris) cannot hold the thread. */
static int recv_line(int fd, char *buf, int maxlen, long long deadline, int *total) {
    int n = 0;
    char c, prev = 0;
    while (n < maxlen - 1) {
        int w = wait_readable(fd, deadline);
        if (w == 0) return RL_TIMEOUT;
        if (w < 0) return RL_CLOSED;
        ssize_t r = recv(fd, &c, 1, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return RL_CLOSED;
        if (++*total > MAX_HEADER_BLOCK) return RL_TOOLONG;
        if (prev == '\r' && c == '\n') { buf[n-1] = '\0'; return n-1; }
        buf[n++] = c;
        prev = c;
    }
    return RL_TOOLONG;
}

static void parse_query(http_request_t *req) {
    char *q = strchr(req->uri, '?');
    if (q) {
        snprintf(req->query, sizeof(req->query), "%s", q + 1);   /* uri and query are the same size */
        size_t plen = (size_t)(q - req->uri);
        if (plen >= sizeof(req->path)) plen = sizeof(req->path) - 1;
        memcpy(req->path, req->uri, plen);
        req->path[plen] = '\0';
    } else {
        snprintf(req->path, sizeof(req->path), "%s", req->uri);
    }
}

/* Reject path traversal */
static int safe_path(const char *path) {
    return strstr(path, "..") == NULL;
}

int parse_content_length(const char *s, long long *out) {
    /* RFC 9112: Content-Length = 1*DIGIT. No sign, no spaces inside, no trailing junk. */
    long long v = 0;
    int digits = 0;
    while (*s == ' ' || *s == '\t') s++;
    for (; *s >= '0' && *s <= '9'; s++, digits++) {
        if (v > (9223372036854775807LL - (*s - '0')) / 10) return -1;   /* overflow */
        v = v * 10 + (*s - '0');
    }
    while (*s == ' ' || *s == '\t') s++;
    if (digits == 0 || *s != '\0') return -1;
    *out = v;
    return 0;
}

int parse_request(int fd, http_request_t *req, int header_timeout_s) {
    char line[MAX_URI_LEN + 64];
    long long deadline = now_ms() + (long long)header_timeout_s * 1000;
    int total = 0, r;

    /* Request line */
    r = recv_line(fd, line, sizeof(line), deadline, &total);
    if (r == RL_TIMEOUT) return total ? 408 : -1;  /* idle connect with no bytes: just close */
    if (r == RL_TOOLONG) return 414;
    if (r < 0) return -1;
    if (sscanf(line, "%15s %8191s %15s",
               req->method, req->uri, req->version) != 3) return 400;
    if (!safe_path(req->uri)) return 400;
    parse_query(req);

    /* Headers */
    req->nheaders = 0;
    for (;;) {
        r = recv_line(fd, line, sizeof(line), deadline, &total);
        if (r == RL_TIMEOUT) return 408;
        if (r == RL_TOOLONG) return 431;
        if (r < 0) return -1;
        if (line[0] == '\0') break;
        char *colon = strchr(line, ':');
        if (!colon || colon == line) return 400;
        if (req->nheaders >= MAX_HEADERS) return 431;
        *colon = '\0';
        http_header_t *h = &req->headers[req->nheaders++];
        const char *val = colon + 1;          /* may be the terminator */
        while (*val == ' ' || *val == '\t') val++;
        /* Too long to store whole: refuse rather than act on a truncated name or value. */
        size_t klen = strlen(line), vlen = strlen(val);
        if (klen >= sizeof(h->key) || vlen >= sizeof(h->value)) return 431;
        memcpy(h->key, line, klen + 1);
        memcpy(h->value, val, vlen + 1);
    }

    /* Body framing: one valid Content-Length or none. Chunked bodies are not supported,
     * and refusing them (instead of ignoring the header) avoids request smuggling. */
    long long clen = -1;
    for (int i = 0; i < req->nheaders; i++) {
        if (strcasecmp(req->headers[i].key, "Transfer-Encoding") == 0) return 501;
        if (strcasecmp(req->headers[i].key, "Content-Length") == 0) {
            long long v;
            if (parse_content_length(req->headers[i].value, &v) < 0) return 400;
            if (clen >= 0 && v != clen) return 400;
            clen = v;
        }
    }
    if (clen > MAX_BODY_LEN) return 413;
    if (clen > 0) {
        req->body = malloc((size_t)clen + 1);
        if (!req->body) return 500;
        long long body_deadline = now_ms() + (long long)CONN_TIMEOUT * 1000;
        long long got = 0;
        while (got < clen) {
            int w = wait_readable(fd, body_deadline);
            if (w == 0) return 408;
            if (w < 0) return -1;
            ssize_t n = recv(fd, req->body + got, (size_t)(clen - got), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return 400;   /* body shorter than Content-Length */
            got += n;
        }
        req->body[got] = '\0';
        req->body_len  = (int)got;
    }
    return 0;
}

void free_request(http_request_t *req) {
    if (req->body) { free(req->body); req->body = NULL; }
}
