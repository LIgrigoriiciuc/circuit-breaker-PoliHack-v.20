#!/bin/sh
# Shows the network separation of `docker compose up`: the attacker's box
# reaches the gate and the honeypot, but not the controllers.
cd "$(dirname "$0")/.." || exit 2

# Git Bash on Windows must not rewrite paths inside arguments.
export MSYS_NO_PATHCONV=1

CONTROLLER_IP=172.30.10.10
# A Modbus request: unit 1, read input register 0 (the temperature).
PROBE="printf '\000\001\000\000\000\006\001\004\000\000\000\001' | nc -w 3"
failures=0

attacker() { docker compose exec -T attacker sh -c "$1" 2>&1; }
gate() { docker compose exec -T gate sh -c "$1" 2>&1; }
modbus_answer() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

check() { # description, 0 if as expected
    if [ "$2" -eq 0 ]; then
        echo "  PASS  $1"
    else
        echo "  FAIL  $1"
        failures=$((failures + 1))
    fi
}

if ! attacker true >/dev/null; then
    echo "The containers are not running. Start them with: docker compose up --build"
    exit 2
fi

echo "1. Attacker -> gate (public network)"
out=$(attacker "curl -s -m 5 -o /dev/null -w '%{http_code}' http://gate:3000/api/state")
echo "     GET /api/state: HTTP $out"
[ "$out" = 200 ]; check "the attacker reaches the gate" $?
out=$(attacker "curl -s -m 5 http://gate:3000/honeypot/login")
printf '%s' "$out" | grep -q FrostMaster; check "the attacker reaches the honeypot" $?

echo "2. Attacker -> controller: port scan"
out=$(attacker "nmap -p 502 controller")
printf '%s\n' "$out" | sed 's/^/     /'
! printf '%s' "$out" | grep -q '502/tcp *open'; check "nmap finds no open port 502 on 'controller'" $?
out=$(attacker "nmap -Pn -p 502 --host-timeout 10s $CONTROLLER_IP")
printf '%s\n' "$out" | sed 's/^/     /'
! printf '%s' "$out" | grep -q '502/tcp *open'; check "nmap finds no open port 502 on $CONTROLLER_IP" $?

echo "3. Attacker -> controller: a direct Modbus request"
for target in controller $CONTROLLER_IP; do
    answer=$(modbus_answer "$(attacker "$PROBE $target 502 2>/dev/null")")
    [ -z "$answer" ]; check "no Modbus answer from $target" $?
done

echo "4. Control: the same request from the gate, which may talk to the controller"
answer=$(docker compose exec -T gate sh -c "$PROBE controller 502 | od -An -tx1" 2>&1 | tr -d ' \r\n')
echo "     reply bytes: ${answer:-none}"
case "$answer" in
    000100000005010402*) check "the gate gets a Modbus answer (so the request itself works)" 0 ;;
    *) check "the gate gets a Modbus answer (so the request itself works)" 1 ;;
esac

echo
if [ "$failures" -eq 0 ]; then
    echo "All checks passed: only the gate can talk to the controllers."
else
    echo "$failures check(s) failed."
fi
exit "$failures"
