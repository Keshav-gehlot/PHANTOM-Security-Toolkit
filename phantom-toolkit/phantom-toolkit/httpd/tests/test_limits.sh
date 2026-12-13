#!/usr/bin/env bash
# End-to-end request-limit tests: Content-Length validation, body framing, slowloris
# deadline, oversized heads, HEAD without a body, streamed and >2 GB files.
set -euo pipefail
BIN=${1:-./phantom-httpd}
TMP=$(mktemp -d); PID=; trap 'kill $PID 2>/dev/null || true; rm -rf "$TMP"' EXIT
mkdir -p "$TMP/www/sub"
echo hello > "$TMP/www/index.html"; echo secret > "$TMP/secret.txt"
ln -s "$TMP/secret.txt" "$TMP/www/sub/index.html"            # symlinked directory index
head -c 3000001 /dev/urandom > "$TMP/www/big.bin"             # several send/read chunks
truncate -s 2684354560 "$TMP/www/huge.bin"                    # sparse 2.5 GB file (no disk use)
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
"$BIN" --port "$PORT" --root "$TMP/www" --log "$TMP/access.log" --header-timeout 2 >/dev/null 2>&1 & PID=$!
for _ in $(seq 50); do python3 -c "import socket;socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null && break; sleep 0.1; done
python3 - "$PORT" "$TMP" <<'PY'
import hashlib, socket, sys, time
port, tmp = int(sys.argv[1]), sys.argv[2]; fails = 0

def conn():
    return socket.create_connection(("127.0.0.1", port), 6)

def read_all(s, limit=None):
    data = b""
    try:
        while chunk := s.recv(1 << 20):
            data += chunk
            if limit and len(data) >= limit: break
    except (socket.timeout, ConnectionResetError):
        pass
    s.close(); return data

def req(raw, shut=False, limit=None):
    s = conn(); s.sendall(raw)
    if shut: s.shutdown(socket.SHUT_WR)
    return read_all(s, limit)

def status(d):
    return int(d.split(b" ")[1]) if d.startswith(b"HTTP/") else None

def split(d):
    head, _, body = d.partition(b"\r\n\r\n")
    hdrs = {}
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":"); hdrs[k.strip().lower()] = v.strip()
    return hdrs, body

def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(("ok  " if ok else "FAIL"), name, detail)

def post(cl_lines, body=b"", shut=True):
    return req(b"POST /x HTTP/1.1\r\nHost: x\r\n" + cl_lines + b"\r\n" + body, shut=shut)

for name, lines, body, want in [
    ("Content-Length: -1", b"Content-Length: -1\r\n", b"", 400),
    ("Content-Length: abc", b"Content-Length: abc\r\n", b"", 400),
    ("Content-Length: 10abc", b"Content-Length: 10abc\r\n", b"0123456789", 400),
    ("Content-Length: +5", b"Content-Length: +5\r\n", b"01234", 400),
    ("Content-Length over the 10 MB cap", b"Content-Length: 99999999999\r\n", b"", 413),
    ("two different Content-Lengths", b"Content-Length: 5\r\nContent-Length: 6\r\n", b"012345", 400),
    ("Transfer-Encoding: chunked", b"Transfer-Encoding: chunked\r\n", b"0\r\n\r\n", 501),
    ("body shorter than Content-Length", b"Content-Length: 10\r\n", b"abc", 400),
    ("valid body reaches the router", b"Content-Length: 3\r\n", b"abc", 405),
]:
    got = status(post(lines, body))
    check(name, got == want, f"-> {got} want {want}")

d = req(b"GET /index.html HTTP/1.1\r\nX-Long: " + b"a" * 9000 + b"\r\n\r\n")
check("header line longer than the buffer", status(d) == 431, f"-> {status(d)} want 431")
d = req(b"GET /index.html HTTP/1.1\r\n" + b"".join(b"X-H%d: v\r\n" % i for i in range(70)) + b"\r\n")
check("more than 64 headers", status(d) == 431, f"-> {status(d)} want 431")
d = req(b"GET /index.html HTTP/1.1\r\nX-" + b"n" * 300 + b": v\r\n\r\n")
check("header name too long to store (300 chars)", status(d) == 431, f"-> {status(d)} want 431")
d = req(b"GET /index.html HTTP/1.1\r\nX-Long-Value: " + b"v" * 1100 + b"\r\n\r\n")
check("header value too long to store (1100 chars)", status(d) == 431, f"-> {status(d)} want 431")
d = req(b"GET /index.html HTTP/1.1\r\nX-Fits: " + b"v" * 1000 + b"\r\n\r\n")
check("header value that fits (1000 chars) is served", status(d) == 200, f"-> {status(d)} want 200")
d = req(b"GET /index.html HTTP/1.1\r\nNoColonHere\r\n\r\n")
check("header line without a colon", status(d) == 400, f"-> {status(d)} want 400")

# Slowloris: one header byte every 0.4 s never finishes the head; the server's
# 2 s head deadline must answer 408 well before the client would stop (8 s).
s = conn(); s.settimeout(0.05); s.sendall(b"GET /index.html HTTP/1.1\r\n")
t0, got = time.monotonic(), b""
while time.monotonic() - t0 < 8:
    try:
        s.send(b"X")
    except OSError:
        break
    try:
        chunk = s.recv(4096)
        if not chunk: break
        got += chunk
        if b"\r\n\r\n" in got: break
    except socket.timeout:
        pass
    except OSError:
        break
    time.sleep(0.4)
elapsed = time.monotonic() - t0; s.close()
check("slowloris trickle gets 408 within the head deadline", status(got) == 408 and elapsed < 4,
      f"-> {status(got)} after {elapsed:.1f}s (want 408 in < 4s)")

d = req(b"HEAD /index.html HTTP/1.1\r\nHost: x\r\n\r\n", shut=True)
h, body = split(d)
check("HEAD returns headers only", status(d) == 200 and h.get(b"content-length") == b"6" and body == b"",
      f"-> {status(d)} len={h.get(b'content-length')} body={len(body)}B")
d = req(b"HEAD /nope HTTP/1.1\r\nHost: x\r\n\r\n", shut=True)
h, body = split(d)
check("HEAD error has no body", status(d) == 404 and body == b"", f"-> {status(d)} body={len(body)}B")

want = hashlib.sha256(open(tmp + "/www/big.bin", "rb").read()).hexdigest()
d = req(b"GET /big.bin HTTP/1.1\r\nHost: x\r\n\r\n")
h, body = split(d)
check("3 MB file arrives intact", status(d) == 200 and hashlib.sha256(body).hexdigest() == want
      and h.get(b"content-length") == b"3000001", f"-> {status(d)} {len(body)}B")

d = req(b"HEAD /huge.bin HTTP/1.1\r\nHost: x\r\n\r\n", shut=True)
h, _ = split(d)
check("2.5 GB file: exact Content-Length", h.get(b"content-length") == b"2684354560",
      f"-> {status(d)} len={h.get(b'content-length')}")
d = req(b"GET /huge.bin HTTP/1.1\r\nHost: x\r\n\r\n", limit=4 << 20)
h, body = split(d)
check("2.5 GB file: streaming starts", status(d) == 200 and len(body) > 1 << 20 and body.count(b"\0") == len(body),
      f"-> {status(d)} first {len(body)}B")

d = req(b"GET /sub/ HTTP/1.1\r\nHost: x\r\n\r\n")
check("symlinked directory index is not served", status(d) == 403 and b"secret" not in d, f"-> {status(d)}")
d = req(b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n")
check("normal GET still works", status(d) == 200 and split(d)[1] == b"hello\n", f"-> {status(d)}")
sys.exit(1 if fails else 0)
PY
