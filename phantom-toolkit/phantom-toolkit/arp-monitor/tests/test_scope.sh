#!/usr/bin/env bash
# phantom-arp authorised-scope guardrails, loopback/documentation addresses only.
# Every case uses --check-scope, which validates the scope and exits before any
# socket is opened or any ARP packet is sent, so no root is needed and no
# third-party network is touched.
set -uo pipefail
BIN=${1:-./phantom-arp}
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

run() { out=$(timeout 20 "$BIN" "$@" 2>&1); rc=$?; }

LOG="$TMP/arp.log"
run --mode monitor -i lo --check-scope -l "$LOG"
[ $rc -eq 0 ] && echo "$out" | grep -q "passive, no target checks"
check "monitor --check-scope reports a passive scope" $? "(exit $rc)"

run --mode spoof -i lo --target 127.0.0.1 --gateway 127.0.0.1 --check-scope -l "$LOG"
[ $rc -eq 0 ] && echo "$out" | grep -q "target 127.0.0.1: allowed" && echo "$out" | grep -q "gateway 127.0.0.1: allowed"
check "loopback target and gateway allowed by default" $? "(exit $rc)"

grep -q "Scope:" "$LOG"
check "scope is written to the anomaly log" $? ""

run --mode spoof -i lo --target 203.0.113.10 --gateway 127.0.0.1 --check-scope -l "$LOG"
[ $rc -eq 2 ] && echo "$out" | grep -q "REFUSED" && echo "$out" | grep -q "authorised-scope"
check "public target refused without --authorised-scope" $? "(exit $rc)"

run --mode spoof -i lo --target 203.0.113.10 --gateway 127.0.0.1 --check-scope --authorised-scope -l "$LOG"
[ $rc -eq 0 ] && echo "$out" | grep -q "target 203.0.113.10: allowed"
check "public target allowed with --authorised-scope (check only)" $? "(exit $rc)"

run --mode spoof -i lo --target 127.0.0.1 --gateway 198.51.100.1 --check-scope -l "$LOG"
[ $rc -eq 2 ] && echo "$out" | grep -q "gateway 198.51.100.1: REFUSED"
check "public gateway refused without --authorised-scope" $? "(exit $rc)"

run --mode spoof -i lo --target 127.0.0.1 --gateway 127.0.0.1 --scope "$TMP/loopback.txt" --check-scope -l "$LOG"
[ $rc -eq 0 ] && echo "$out" | grep -q "file .*loopback.txt"
check "scope file containing loopback allows it" $? "(exit $rc)"

run --mode spoof -i lo --target 127.0.0.1 --gateway 127.0.0.1 --scope "$TMP/private.txt" --check-scope -l "$LOG"
[ $rc -eq 2 ] && echo "$out" | grep -q "not in scope file"
check "scope file excludes a target outside its CIDRs" $? "(exit $rc)"

run --mode spoof -i lo --target 203.0.113.10 --gateway 203.0.113.10 --scope "$TMP/public.txt" --check-scope -l "$LOG"
[ $rc -eq 2 ] && echo "$out" | grep -q "authorised-scope"
check "public CIDR in scope file still needs --authorised-scope" $? "(exit $rc)"

run --mode spoof -i lo --target 203.0.113.10 --gateway 203.0.113.10 --scope "$TMP/public.txt" --authorised-scope --check-scope -l "$LOG"
[ $rc -eq 0 ] && echo "$out" | grep -q "target 203.0.113.10: allowed" && echo "$out" | grep -q "gateway 203.0.113.10: allowed"
check "public CIDR in scope file allowed with --authorised-scope" $? "(exit $rc)"

run --mode spoof -i lo --target 300.1.1.1 --gateway 127.0.0.1 --check-scope -l "$LOG"
[ $rc -eq 1 ] && echo "$out" | grep -q "Invalid --target"
check "malformed target refused" $? "(exit $rc)"

run --mode spoof -i lo --check-scope -l "$LOG"
[ $rc -eq 1 ] && echo "$out" | grep -q "requires --target and --gateway"
check "spoof mode without target/gateway refused" $? "(exit $rc)"

run --mode monitor -i lo --scope "$TMP/private.txt" --check-scope -l "$LOG"
[ $rc -eq 0 ] && echo "$out" | grep -q "Scope: file .*private.txt"
check "monitor mode logs the loaded scope file" $? "(exit $rc)"

run --mode bogus -i lo --check-scope -l "$LOG"
[ $rc -eq 1 ] && echo "$out" | grep -q "Unknown mode"
check "unknown mode refused" $? "(exit $rc)"

exit $((fails > 0))
