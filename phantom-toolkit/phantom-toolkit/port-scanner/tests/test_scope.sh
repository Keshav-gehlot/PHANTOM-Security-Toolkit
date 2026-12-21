#!/usr/bin/env bash
# phantom-scan authorised-scope guardrails, loopback/documentation addresses only.
# --check-scope exits before any packet is sent, so the public-range cases below
# never touch a third-party network. The one real scan targets 127.0.0.1.
set -uo pipefail
BIN=${1:-./phantom-scan}
fails=0
check() { if [ "$2" = 0 ]; then echo "ok   $1"; else echo "FAIL $1 $3"; fails=$((fails+1)); fi; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/loopback.txt" <<'EOF'
# lab scope
127.0.0.0/8
EOF
cat > "$TMP/private.txt" <<'EOF'
10.0.0.0/8
192.168.0.0/16
EOF
cat > "$TMP/public.txt" <<'EOF'
203.0.113.0/24
EOF
cat > "$TMP/bad.txt" <<'EOF'
127.0.0.0/33
EOF

run() { out=$(timeout 20 "$BIN" "$@" 2>&1); rc=$?; }

run 127.0.0.1 --check-scope
[ $rc -eq 0 ] && echo "$out" | grep -q "target 127.0.0.1: allowed" && echo "$out" | grep -q "default ("
check "loopback allowed by default" $? "(exit $rc)"

run 10.1.2.3 --check-scope
[ $rc -eq 0 ] && echo "$out" | grep -q "target 10.1.2.3: allowed"
check "RFC1918 target allowed by default" $? "(exit $rc)"

run 203.0.113.10 --check-scope
[ $rc -eq 2 ] && echo "$out" | grep -q "REFUSED" && echo "$out" | grep -q "authorised-scope"
check "public target refused without --authorised-scope" $? "(exit $rc)"

run 203.0.113.10 --check-scope --authorised-scope
[ $rc -eq 0 ] && echo "$out" | grep -q "target 203.0.113.10: allowed" && echo "$out" | grep -q "authorised-scope: yes"
check "public target allowed with --authorised-scope (check only)" $? "(exit $rc)"

run 127.0.0.1 --check-scope --scope "$TMP/loopback.txt"
[ $rc -eq 0 ] && echo "$out" | grep -q "file .*loopback.txt"
check "scope file containing loopback allows it" $? "(exit $rc)"

run 127.0.0.1 --check-scope --scope "$TMP/private.txt"
[ $rc -eq 2 ] && echo "$out" | grep -q "not in scope file"
check "scope file excludes a target outside its CIDRs" $? "(exit $rc)"

run 203.0.113.10 --check-scope --scope "$TMP/public.txt"
[ $rc -eq 2 ] && echo "$out" | grep -q "authorised-scope"
check "public CIDR in scope file still needs --authorised-scope" $? "(exit $rc)"

run 203.0.113.10 --check-scope --scope "$TMP/public.txt" --authorised-scope
[ $rc -eq 0 ] && echo "$out" | grep -q "target 203.0.113.10: allowed"
check "public CIDR in scope file allowed with --authorised-scope" $? "(exit $rc)"

run 224.0.0.1 --check-scope
[ $rc -eq 2 ] && echo "$out" | grep -q "not a unicast host address"
check "multicast target refused" $? "(exit $rc)"

run 127.0.0.1 --check-scope --scope "$TMP/bad.txt"
[ $rc -eq 1 ] && echo "$out" | grep -q "invalid scope entry"
check "invalid scope entry refused" $? "(exit $rc)"

run 127.0.0.1 --check-scope --scope "$TMP/does-not-exist.txt"
[ $rc -eq 1 ] && echo "$out" | grep -q "cannot open scope file"
check "missing scope file refused" $? "(exit $rc)"

run 999.1.1.1 --check-scope
[ $rc -eq 1 ] && echo "$out" | grep -q "Invalid IP address"
check "malformed target refused" $? "(exit $rc)"

# The guard must not block a legitimate loopback scan.
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
python3 -c "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',$PORT));s.listen(8);time.sleep(30)" & LPID=$!
trap 'kill $LPID 2>/dev/null; rm -rf "$TMP"' EXIT
sleep 0.5
run 127.0.0.1 -sT -p "$PORT" --timeout 300 --scope "$TMP/loopback.txt"
[ $rc -eq 0 ] && echo "$out" | grep -q "1 open port" && echo "$out" | grep -q "Scope: file"
check "scoped loopback scan still finds the open port and logs the scope" $? "(exit $rc)"

exit $((fails > 0))
