#!/usr/bin/env bash
# End-to-end: start phantom-httpd on a free port and send raw requests (curl would
# normalise "../" away, so a small Python socket client is used instead).
set -euo pipefail
BIN=${1:-./phantom-httpd}
TMP=$(mktemp -d); trap 'kill $PID 2>/dev/null || true; rm -rf "$TMP"' EXIT
mkdir -p "$TMP/www" "$TMP/www-secret"
echo hello > "$TMP/www/index.html"; echo secret > "$TMP/www-secret/key.txt"; echo secret > "$TMP/secret.txt"
ln -s "$TMP/secret.txt" "$TMP/www/leak.txt"
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
"$BIN" --port "$PORT" --root "$TMP/www" --log "$TMP/access.log" >/dev/null 2>&1 & PID=$!
for _ in $(seq 50); do python3 -c "import socket;socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null && break; sleep 0.1; done
python3 - "$PORT" <<'PY'
import socket, sys
port = int(sys.argv[1]); fails = 0
def req(raw):
    s = socket.create_connection(("127.0.0.1", port), 3); s.sendall(raw); data = b""
    try:
        while chunk := s.recv(65536): data += chunk
    except (socket.timeout, ConnectionResetError): pass
    s.close(); return data
def status(target, extra=b""):
    d = req(b"GET " + target + b" HTTP/1.1\r\nHost: x\r\n" + extra + b"\r\n")
    return (int(d.split(b" ")[1]) if d.startswith(b"HTTP/") else None), d
cases = [
    (b"/index.html", 200), (b"/health", 200), (b"/nope", 404),
    (b"/leak.txt", 403),                    # symlink escape
    (b"-secret/key.txt", 400),              # sibling-prefix escape, worked before this fix
    (b"/%2e%2e/secret.txt", 400), (b"/./index.html", 400),
]
for target, want in cases:
    got, body = status(target)
    ok = got == want and b"secret" not in body
    fails += not ok
    print(("ok  " if ok else "FAIL"), target.decode(), "->", got, "want", want)
got, body = status(b"/index.html", b"Empty-Header:\r\nX-Other:\r\n")
ok = got == 200; fails += not ok
print(("ok  " if ok else "FAIL"), "empty header values ->", got)
rawdots = req(b"GET /../secret.txt HTTP/1.1\r\n\r\n")
ok = b"secret" not in rawdots; fails += not ok
print(("ok  " if ok else "FAIL"), "raw ../ never serves the file (connection dropped or error)")
sys.exit(1 if fails else 0)
PY
