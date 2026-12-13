#!/usr/bin/env bash
# phantom-scan option parsing, loopback only: -sT/-sV/--top-ports/--timeout must not crash
# (they segfaulted before), an open local port is found, an over-long -p list is refused
# instead of being silently cut, and a list with no valid ports is refused.
set -uo pipefail
BIN=${1:-./phantom-scan}
fails=0
check() { if [ "$2" = 0 ]; then echo "ok   $1"; else echo "FAIL $1 $3"; fails=$((fails+1)); fi; }
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
python3 -c "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',$PORT));s.listen(8);time.sleep(30)" & LPID=$!
trap 'kill $LPID 2>/dev/null' EXIT
sleep 0.5
for args in "-sT -p $PORT --timeout 300" "-sV -p $PORT --timeout 300" "--top-ports 3 --timeout 100" "-p $PORT"; do
  out=$(timeout 30 "$BIN" 127.0.0.1 $args 2>&1); rc=$?
  check "phantom-scan 127.0.0.1 $args runs" $rc "(exit $rc)"
done
out=$(timeout 30 "$BIN" 127.0.0.1 -sT -p "$PORT" --timeout 300 2>&1)
echo "$out" | grep -q "1 open port" ; check "open loopback port $PORT is reported" $? ""
LONG=$(python3 -c 'print(",".join(["1"]*130) + ",8080")')     # 268 chars
out=$(timeout 30 "$BIN" 127.0.0.1 -p "$LONG" --timeout 100 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q "too long"; check "over-long -p list refused, not truncated" $? "(exit $rc)"
out=$(timeout 30 "$BIN" 127.0.0.1 -p "," --timeout 100 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q "No valid ports"; check "-p with no ports refused" $? "(exit $rc)"
exit $((fails > 0))
