/* main.c — phantom-arp entry point */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include "../include/arp.h"
#include "../../common/scope.h"

static void usage(const char *p) {
    fprintf(stderr,
        "Usage: %s --mode <monitor|spoof> -i <iface> [options]\n"
        "  --mode monitor         Passive ARP anomaly detection\n"
        "  --mode spoof           ARP cache poisoning (needs root)\n"
        "  -i <iface>             Network interface\n"
        "  --target <ip>          Victim IP (spoof mode)\n"
        "  --gateway <ip>         Gateway IP (spoof mode)\n"
        "  --scope <file>         CIDR allowlist (one IP/CIDR per line)\n"
        "  --authorised-scope     Allow public addresses (written permission required)\n"
        "  --check-scope          Validate target/gateway against the scope and exit\n"
        "  -v                     Verbose\n"
        "  -l <logfile>           Anomaly log file\n"
        "Public addresses are refused unless --authorised-scope is given. The active\n"
        "scope is logged with every run.\n", p);
    exit(1);
}

int main(int argc, char *argv[]) {
    memset(&g_arp_cfg, 0, sizeof(g_arp_cfg));
    strncpy(g_arp_cfg.logfile, LOG_FILE, sizeof(g_arp_cfg.logfile)-1);

    static struct option opts[] = {
        {"mode",    required_argument,0,'m'},
        {"target",  required_argument,0,'t'},
        {"gateway", required_argument,0,'g'},
        {"scope",   required_argument,0,3},
        {"authorised-scope", no_argument,0,4},
        {"check-scope",      no_argument,0,5},
        {0,0,0,0}
    };
    int opt, idx;
    char scope_file[256] = "";
    int authorised_scope = 0;
    int check_scope = 0;
    while ((opt = getopt_long(argc, argv, "i:vl:", opts, &idx)) != -1) {
        switch (opt) {
            case 'i': strncpy(g_arp_cfg.interface, optarg, sizeof(g_arp_cfg.interface)-1); break;
            case 'm': strncpy(g_arp_cfg.mode,      optarg, sizeof(g_arp_cfg.mode)-1); break;
            case 't': strncpy(g_arp_cfg.target_ip, optarg, sizeof(g_arp_cfg.target_ip)-1); break;
            case 'g': strncpy(g_arp_cfg.gateway_ip,optarg, sizeof(g_arp_cfg.gateway_ip)-1); break;
            case 'v': g_arp_cfg.verbose = 1; break;
            case 'l': strncpy(g_arp_cfg.logfile,   optarg, sizeof(g_arp_cfg.logfile)-1); break;
            case 3:
                if (strlen(optarg) >= sizeof(scope_file)) {
                    fprintf(stderr, "Scope file path too long (max %zu chars)\n", sizeof(scope_file) - 1);
                    return 1;
                }
                memcpy(scope_file, optarg, strlen(optarg) + 1);
                break;
            case 4: authorised_scope = 1; break;
            case 5: check_scope = 1; break;
        }
    }

    if (!g_arp_cfg.interface[0] || !g_arp_cfg.mode[0]) usage(argv[0]);

    /* Authorised-scope guardrail: runs before any packet is sent. */
    scope_policy_t scope;
    scope_policy_init(&scope);
    char scope_err[SCOPE_MSG_LEN];
    if (scope_file[0] &&
        scope_load_file(&scope, scope_file, scope_err, sizeof(scope_err)) != 0) {
        fprintf(stderr, "Scope error: %s\n", scope_err);
        return 1;
    }
    char scope_desc[SCOPE_SOURCE_LEN + 80];
    scope_describe(&scope, scope_desc, sizeof(scope_desc));

    if (strcmp(g_arp_cfg.mode, "monitor") == 0) {
        char scope_line[1024];
        snprintf(scope_line, sizeof(scope_line),
                 "Scope: %s | monitor mode on %s (passive, no target checks)",
                 scope_desc, g_arp_cfg.interface);
        printf("%s\n", scope_line);
        arp_log(scope_line);
        if (check_scope) return 0;

        printf("\033[1;33m"
               "╔══════════════════════════════════════╗\n"
               "║     PHANTOM-ARP  v1.0                ║\n"
               "║     ARP Monitor / Spoofer            ║\n"
               "╚══════════════════════════════════════╝\n"
               "\033[0m");
        arp_monitor_run();
    } else if (strcmp(g_arp_cfg.mode, "spoof") == 0) {
        if (!g_arp_cfg.target_ip[0] || !g_arp_cfg.gateway_ip[0]) {
            fprintf(stderr, "Spoof mode requires --target and --gateway\n");
            usage(argv[0]);
        }

        uint32_t target, gateway;
        if (scope_parse_ip(g_arp_cfg.target_ip, &target) != 0) {
            fprintf(stderr, "Invalid --target IP address: %s\n", g_arp_cfg.target_ip);
            return 1;
        }
        if (scope_parse_ip(g_arp_cfg.gateway_ip, &gateway) != 0) {
            fprintf(stderr, "Invalid --gateway IP address: %s\n", g_arp_cfg.gateway_ip);
            return 1;
        }

        char target_reason[SCOPE_MSG_LEN];
        char gateway_reason[SCOPE_MSG_LEN];
        int target_ok = scope_target_allowed(&scope, target, authorised_scope,
                                             target_reason, sizeof(target_reason));
        int gateway_ok = scope_target_allowed(&scope, gateway, authorised_scope,
                                              gateway_reason, sizeof(gateway_reason));

        char scope_line[1024];
        snprintf(scope_line, sizeof(scope_line),
                 "Scope: %s | authorised-scope: %s | target %s: %s%s%s | gateway %s: %s%s%s",
                 scope_desc, authorised_scope ? "yes" : "no",
                 g_arp_cfg.target_ip,
                 target_ok ? "allowed" : "REFUSED (",
                 target_ok ? "" : target_reason,
                 target_ok ? "" : ")",
                 g_arp_cfg.gateway_ip,
                 gateway_ok ? "allowed" : "REFUSED (",
                 gateway_ok ? "" : gateway_reason,
                 gateway_ok ? "" : ")");
        printf("%s\n", scope_line);
        arp_log(scope_line);

        if (!target_ok || !gateway_ok) {
            fprintf(stderr, "Refusing to spoof: target or gateway is outside the authorised scope\n");
            return 2;
        }
        if (check_scope) return 0;

        printf("\033[1;33m"
               "╔══════════════════════════════════════╗\n"
               "║     PHANTOM-ARP  v1.0                ║\n"
               "║     ARP Monitor / Spoofer            ║\n"
               "╚══════════════════════════════════════╝\n"
               "\033[0m");
        arp_spoof_run();
    } else {
        fprintf(stderr, "Unknown mode: %s\n", g_arp_cfg.mode);
        usage(argv[0]);
    }
    return 0;
}
