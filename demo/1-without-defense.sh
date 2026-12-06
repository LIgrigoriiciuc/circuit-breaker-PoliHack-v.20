#!/usr/bin/env bash
# Scenario 1: a stolen password with our protection switched off.
source "$(dirname "$0")/lib.sh"

title "1. Without protection"
fresh
say "One stolen contractor password, and no gate: let's see what it can do."
pause

run defense off
run attack mass-defrost
say "All 20 stores are defrosting: the whole fleet, 450 kW of cooling. The meter shows 675 because on a hot day each store counts 1.5x. The limit is 100."
pause

"$CB" reset >/dev/null
