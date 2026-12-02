# AUTOPILOT — PHANTOM Security Toolkit
## Queue
- [x] 1. phantom-httpd: safe static-file path resolution (traversal, encoded dot-dot, sibling-prefix and symlink escapes, no silent truncation) + empty-header parsing fix, unit + end-to-end tests, Linux CI
- [ ] 2. phantom-httpd: request limits – reject bad/negative Content-Length with 400, per-connection read timeout (slowloris), HEAD returns no body, send_file handles short reads and files > 2 GB
- [ ] 3. Fix the remaining compiler warnings across the Linux tools (implicit declarations, truncation) and build with -Werror in CI
- [ ] 4. Authorised-scope guardrails for phantom-scan and phantom-arp: explicit target allowlist / CIDR scope file, refuse public ranges unless --authorised-scope is given, log scope with each run
- [ ] 5. Unit tests for the DNS packet parser and IDS rule matcher (malformed packets, length fields)
- [ ] 6. Windows build (CMake + MinGW/vcpkg) in CI on windows-latest
- [ ] 7. BLOCKED: needs Keshav – the nightly brief describes PHANTOM as FastAPI + React, but this repo is C/C++ (Windows CMake toolkit + Linux tools in phantom-toolkit/). Confirm the direction or point to the right repo — FastAPI/React tasks (SSRF/DNS-rebinding, RBAC, dashboard)
- [ ] 8. BLOCKED: needs Keshav – compiled binaries (phantom-httpd, phantom-ids, …) are committed in git and are stale/non-executable; OK to remove them from git and ignore them? — remove tracked binaries
- [ ] 9. BLOCKED: needs Keshav – keylogger and reverse-shell modules in src/modules: keep with lab-only guardrails (consent banner, loopback/allowlist only) or remove? — offensive-module guardrails
## Run log
- 2026-12-03 (IST) · app · phantom-httpd static files now go through resolve_static_path(): percent-decode, reject non-/ paths, ./.. segments and backslashes, realpath() containment in the document root, no truncation; header values with nothing after ':' no longer read past the line. Old build served files outside the root via a symlink and via "-secret/…" (verified); new build returns 403/400. Added Linux CI; its first run exposed GCC 14 build errors (implicit declarations) in dns-resolver and arp-monitor, fixed in e578e89 with no behaviour change. · fa76c2a, e578e89 · tests: pass (27 unit checks, 9 end-to-end cases) · skills: engineering:testing-strategy · next: 2. request limits · blockers: 7 (brief vs repo), 8 (tracked binaries), 9 (offensive modules)
