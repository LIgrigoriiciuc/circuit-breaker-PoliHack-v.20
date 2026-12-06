#!/usr/bin/env bash
# Scenario 8: the central server itself is hacked and offers a huge quota.
source "$(dirname "$0")/lib.sh"

title "8. Hacked central server"
fresh
say "Even if the central server is hacked and offers store 1 a 500 kW quota..."
pause

run hacked-coordinator
say "The gate checks it against the owner's fixed cap and refuses."
pause
