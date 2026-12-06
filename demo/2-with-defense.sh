#!/usr/bin/env bash
# Scenario 2: the same attack, with the gate on.
source "$(dirname "$0")/lib.sh"

title "2. With protection"
fresh
say "Same stolen password, same attack, but now the gate is on."
pause

run attack mass-defrost
say "Only 6 stores got through: 90 of 100 kW. The rest were blocked, and the other 10 aren't even this contractor's."
say "A valid password still can't take down more than the limit allows."
pause
