#!/usr/bin/env bash
# Scenario 4: an attacker fakes the sensor to get the budget back. Takes about 10 s.
source "$(dirname "$0")/lib.sh"

title "4. Fake sensor reading"
fresh
say "The attacker defrosts store 1, then fakes a sensor that says '-18 degrees, all good' to get the budget back."
pause

run attack spoof --store 1
say "A real store can't cool that fast with the compressor off. Physically impossible: store 1 goes to safe mode and keeps its budget."
say "Safe mode doesn't turn anything off. It only blocks remote changes."
pause

run unlock
