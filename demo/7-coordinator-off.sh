#!/usr/bin/env bash
# Scenario 7: the central server is lost; stores can only use their own small quota.
source "$(dirname "$0")/lib.sh"

title "7. Central server lost"
fresh
say "Imagine the connection to headquarters drops. Each store may only spend its own small offline quota."
pause

run coordinator off
run attack mass-defrost
say "Only stores 2 and 6 got through, 30 kW. Without the central server the fleet can't exceed its limit."
pause

run coordinator on
