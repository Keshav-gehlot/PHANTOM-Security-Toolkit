/* server.c — TCP listener + thread-per-connection */
#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "../include/httpd.h"

httpd_config_t g_httpd_cfg;
static int g_active;   /* connections being served; only touched with __atomic builtins */

/* Over the cap: a fixed 503, sent non-blocking so a client that never reads
 * cannot stall the accept loop, then close. */
static void reject_busy(int fd) {
    static const char r[] =
        "HTTP/1.1 503 Service Unavailable\r\nServer: phantom-httpd/1.0\r\n"
        "Content-Type: text/plain\r\nContent-Length: 12\r\nRetry-After: 1\r\n"
        "Connection: close\r\n\r\nServer busy\n";
    ssize_t n = send(fd, r, sizeof(r) - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    (void)n;
    close(fd);
}

typedef struct { int fd; char ip[INET_ADDRSTRLEN]; } conn_t;

static void *handle_conn(void *arg) {
    conn_t *c = (conn_t *)arg;
    int fd = c->fd;
    g_client_ip = c->ip;

    /* Backstops: no single recv or send may block longer than CONN_TIMEOUT
     * (the send one stops a client that never reads from pinning the thread). */
    struct timeval tv = { CONN_TIMEOUT, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    http_request_t req;
    memset(&req, 0, sizeof(req));

    int rc = parse_request(fd, &req, g_httpd_cfg.header_timeout);
    g_head_only = strcmp(req.method, "HEAD") == 0;
    if (rc == 0) {
        router_dispatch(fd, &req);
    } else if (rc > 0) {
        send_error(fd, rc);
    }

    free_request(&req);
    close(fd);
    free(c);
    __atomic_sub_fetch(&g_active, 1, __ATOMIC_SEQ_CST);
    return NULL;
}

void server_run(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); exit(1); }

    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {0};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons((uint16_t)g_httpd_cfg.port);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); exit(1);
    }
    if (listen(srv, BACKLOG) < 0) {
        perror("listen"); exit(1);
    }

    signal(SIGPIPE, SIG_IGN);
    printf("\033[1;33m[HTTPD]\033[0m Listening on port %d, root=%s, max-conns=%d\n",
           g_httpd_cfg.port, g_httpd_cfg.root, g_httpd_cfg.max_threads);

    while (1) {
        struct sockaddr_in cli;
        socklen_t cli_len = sizeof(cli);
        int fd = accept(srv, (struct sockaddr *)&cli, &cli_len);
        if (fd < 0) continue;

        /* Cap concurrent connections: one thread each, so this also caps threads. */
        if (__atomic_add_fetch(&g_active, 1, __ATOMIC_SEQ_CST) > g_httpd_cfg.max_threads) {
            __atomic_sub_fetch(&g_active, 1, __ATOMIC_SEQ_CST);
            reject_busy(fd);
            continue;
        }

        conn_t *c = malloc(sizeof(conn_t));
        if (!c) { __atomic_sub_fetch(&g_active, 1, __ATOMIC_SEQ_CST); close(fd); continue; }
        c->fd = fd;
        inet_ntop(AF_INET, &cli.sin_addr, c->ip, sizeof(c->ip));

        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        int err = pthread_create(&tid, &attr, handle_conn, c);
        pthread_attr_destroy(&attr);
        if (err) {   /* no thread: answer 503 rather than leak the fd and the slot */
            __atomic_sub_fetch(&g_active, 1, __ATOMIC_SEQ_CST);
            reject_busy(fd);
            free(c);
        }
    }
    close(srv);
}
