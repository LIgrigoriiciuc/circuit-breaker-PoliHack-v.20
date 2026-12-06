#!/usr/bin/env bash
# The 3-minute demo: without protection, with protection, tricked AI.
# Run from the project folder:  bash demo/main-demo.sh
dir="$(dirname "$0")"

bash "$dir/1-without-defense.sh"
bash "$dir/2-with-defense.sh"
bash "$dir/3-poisoned-ai.sh"

echo
echo "We don't just check who gets in. We limit the damage anyone who gets in can do."
