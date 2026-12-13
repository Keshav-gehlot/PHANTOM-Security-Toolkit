#!/usr/bin/env bash
# End-to-end: --max-conns caps concurrent connections (the extra one gets 503 at once),
# slots are released when connections end, bad --max-conns values are refused, and the
# access log records the real client IP instead of a placeholder.
set -euo pipefail
BIN=${1:-./phantom-httpd}
TMP=$(mktemp -d); PID=; trap 'kill $PID 2>/dev/null || true; rm -rf "$TMP"' EXIT
mkdir -p "$TMP/www"; echo hello > "$TMP/www/index.html"
fails=0
for bad in 0 -1 abc 4097 ""; do
  if "$BIN" --port 1 --root "$TMP/www" --max-conns "$bad" >/dev/null 2>&1; then
    echo "FAIL --max-conns '$bad' accepted"; fails=$((fails+1))
  else echo "ok   --max-conns '$bad' refused"; fi
done
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
"$BIN" --port "$PORT" --root "$TMP/www" --log "$TMP/access.log" --header-timeout 20 --max-conns 2 >/dev/null 2>&1 & PID=$!
for _ in $(seq 50); do python3 -c "import socket;socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null && break; sleep 0.1; done
sleep 0.3   # let the readiness-probe connections' threads finish
python3 - "$PORT" "$TMP" "$fails" <<'PY'
import socket, sys, time
port, tmp, fails = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])

def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(("ok  " if ok else "FAIL"), name, detail)

def get(path="/index.html", timeout=3):
    s = socket.create_connection(("127.0.0.1", port), timeout)
    s.sendall(b"GET " + path.encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n")
    data = b""
    try:
        while c := s.recv(65536): data += c
    except (socket.timeout, ConnectionResetError): pass
    s.close()
    return int(data.split(b" ")[1]) if data.startswith(b"HTTP/") else None

# Hold both slots with half-sent requests (each pins a server thread in header parsing).
held = []
for _ in range(2):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.sendall(b"GET /index.html HTTP/1.1\r\n"); held.append(s)
time.sleep(0.3)
t0 = time.monotonic(); st = get(); dt = time.monotonic() - t0
check("third concurrent connection gets 503", st == 503, f"-> {st}")
check("503 comes at once, not after a timeout", dt < 1.0, f"{dt:.2f}s")

for s in held: s.close()
st = None
for _ in range(30):          # slots free once the server threads see the close
    st = get()
    if st == 200: break
    time.sleep(0.1)
check("slots released after the held connections close", st == 200, f"-> {st}")

ok = sum(get() == 200 for _ in range(20))
check("20 sequential requests all served (no slot leak)", ok == 20, f"{ok}/20")

log = open(tmp + "/access.log").read().splitlines()
check("access log has entries", len(log) >= 21, f"{len(log)} lines")
check("every entry starts with the real client IP 127.0.0.1",
      bool(log) and all(l.startswith("127.0.0.1 ") for l in log),
      repr(log[0][:40]) if log else "")
sys.exit(1 if fails else 0)
PY
