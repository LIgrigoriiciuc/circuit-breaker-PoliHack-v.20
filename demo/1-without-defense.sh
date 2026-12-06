#!/usr/bin/env bash
# Scenario 1: a stolen password with our protection switched off.
source "$(dirname "$0")/lib.sh"

title "1. Without protection"
fresh
say "One stolen contractor password, and no gate: let's see what it can do."
pause

run defense off
run attack mass-defrost
say "All 20 stores are defrosting: 675 kW at risk, out of 450 kW of cooling. Hot day, so each costs 1.5x."
pause

"$CB" reset >/dev/null
