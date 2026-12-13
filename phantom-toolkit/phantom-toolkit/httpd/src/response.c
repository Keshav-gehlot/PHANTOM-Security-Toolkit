/* response.c — HTTP response builder */
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <sys/socket.h>
#include <errno.h>
#include "../include/httpd.h"
#include "../include/pathsafe.h"

__thread int g_head_only = 0;
__thread const char *g_client_ip = "-";

static const char *status_text(int s) {
    switch (s) {
        case 200: return "OK";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 413: return "Content Too Large";
        case 414: return "URI Too Long";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 503: return "Service Unavailable";
        default:  return "Unknown";
    }
}

static void rfc1123_date(char *buf, size_t len) {
    time_t t = time(NULL);
    struct tm gmt;
    gmtime_r(&t, &gmt);
    strftime(buf, len, "%a, %d %b %Y %H:%M:%S GMT", &gmt);
}

/* Send all of buf, retrying short writes. 0 = done, -1 = peer gone or send timed out. */
static int send_all(int fd, const void *buf, size_t len) {
    const char *p = buf;
    while (len > 0) {
        ssize_t r = send(fd, p, len, MSG_NOSIGNAL);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r; len -= (size_t)r;
    }
    return 0;
}

static int send_headers(int fd, int status, const char *ctype, long long clen,
                        const char *extra_headers) {
    char date[64];
    rfc1123_date(date, sizeof(date));
    char hdr[2048];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Server: phantom-httpd/1.0\r\n"
        "Date: %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %lld\r\n"
        "Connection: close\r\n"
        "%s"
        "\r\n",
        status, status_text(status),
        date,
        ctype ? ctype : "application/octet-stream",
        clen,
        extra_headers ? extra_headers : "");
    if (hlen < 0 || hlen >= (int)sizeof(hdr)) return -1;
    return send_all(fd, hdr, (size_t)hlen);
}

static void linger_close_prep(int fd) {
    /* Linger so client can drain before FIN */
    struct linger sl = {1, 1};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
}

void send_response(int fd, int status, const char *ctype,
                   const uint8_t *body, int blen, const char *extra_headers) {
    /* HEAD gets the same headers, including the Content-Length a GET would have. */
    if (send_headers(fd, status, ctype, blen, extra_headers) == 0 &&
        !g_head_only && body && blen > 0)
        send_all(fd, body, (size_t)blen);
    linger_close_prep(fd);
}

void send_file(int fd, const char *path, const http_request_t *req) {
    struct stat st;
    if (stat(path, &st) < 0) { send_error(fd, 404); return; }

    char actual[4096];
    if (S_ISDIR(st.st_mode)) {
        /* Resolve index.html through the same containment check as any other path,
         * so a symlinked index.html cannot point outside the root. */
        char idx[MAX_URI_LEN + 16];
        size_t plen = strlen(req->path);
        snprintf(idx, sizeof(idx), "%s%sindex.html", req->path,
                 (plen && req->path[plen - 1] == '/') ? "" : "/");
        switch (resolve_static_path(g_httpd_cfg.root, idx, actual, sizeof(actual))) {
            case PATH_OK: break;
            case PATH_NOTFOUND:
            case PATH_FORBIDDEN: send_error(fd, 403); return;
            default: send_error(fd, 400); return;
        }
    } else {
        if (strlen(path) >= sizeof(actual)) { send_error(fd, 400); return; }
        strcpy(actual, path);
    }

    int filefd = open(actual, O_RDONLY);
    if (filefd < 0) { send_error(fd, 404); return; }
    /* Size and type from the open file itself, not the earlier stat (no TOCTOU). */
    if (fstat(filefd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(filefd); send_error(fd, 403); return;
    }

    long long size = (long long)st.st_size, sent = 0;
    if (send_headers(fd, 200, mime_type(actual), size, NULL) == 0 && !g_head_only) {
        /* Stream in chunks: no whole-file buffer, no int overflow past 2 GB,
         * and short reads are handled. */
        static __thread char buf[65536];
        while (sent < size) {
            ssize_t n = read(filefd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;                  /* file shrank: stop, the client sees a short body */
            if (send_all(fd, buf, (size_t)n) < 0) break;
            sent += n;
        }
    }
    close(filefd);
    linger_close_prep(fd);
    logger_access(g_client_ip, req->method, req->uri, 200, sent, "-");
}

void send_error(int fd, int status) {
    char body[256];
    int blen = snprintf(body, sizeof(body),
        "<html><body><h1>%d %s</h1></body></html>",
        status, status_text(status));
    send_response(fd, status, "text/html", (uint8_t *)body, blen, NULL);
}
