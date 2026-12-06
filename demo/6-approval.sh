#!/usr/bin/env bash
# Scenario 6: a job on several stores waits for the owner.
source "$(dirname "$0")/lib.sh"

title "6. Owner approval"
fresh
say "A contractor asks for a defrost on stores 1 to 5 at once. That's bigger than the normal limit, so the owner decides."
pause

output="$("$CB" maintenance)"
echo
echo "${BOLD}\$ cb maintenance${RESET}"
echo "$output"
id="$(echo "$output" | sed -n 's/.*approval #\([0-9]*\).*/\1/p' | head -1)"
if [ -z "$id" ]; then
  echo "Could not find the approval number." >&2
  exit 1
fi
say "Nothing has changed yet. Look at the dashboard: Pending Approvals."
pause

read -r -p "  Approve or deny #$id? [a/d] " answer
if [ "$answer" = "d" ]; then
  run deny "$id"
  say "Denied: nothing happens."
else
  run approve "$id"
  say "Approved: a 3-minute maintenance window above the usual limit. The owner took that decision, and it's logged."
fi
pause
