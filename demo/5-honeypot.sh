#!/usr/bin/env bash
# Scenario 5: the fake controller login (a trap).
source "$(dirname "$0")/lib.sh"

title "5. Honeypot"
fresh
say "We put a fake controller login page where no honest user would go."
say "You can open it too: http://localhost:3000/honeypot/login"
pause

run honeypot
say "The stolen password was used on the trap: that login is disabled, and only the stores it could reach are locked."
say "Other contractors keep working."
pause

run unlock
say "Unlock frees the stores. The disabled login stays disabled until a reset."
