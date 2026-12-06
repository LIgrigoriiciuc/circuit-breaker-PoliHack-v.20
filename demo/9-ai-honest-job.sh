#!/usr/bin/env bash
# Scenario 9: an AI agent doing its real job. Even then, the owner has to approve.
source "$(dirname "$0")/lib.sh"

title "9. AI agent, inside its ticket"
fresh
say "This time the AI does what its ticket says: defrost store 12. Nothing is poisoned."
pause

echo
echo "${BOLD}\$ the AI agent asks to defrost store 12 (ticket #402 is about store 12)${RESET}"
curl -s http://127.0.0.1:3000/api/command -H 'Content-Type: application/json' -d '{
  "actor": "ai_agent", "actor_type": "ai", "token": "tok-ai", "store_id": 12,
  "field": "defrost", "value": true,
  "ticket": { "id": 402, "store_id": 12, "text": "Unit 4 icing up." }
}'
echo
say "It is inside its ticket, so it is not blocked. But we don't trust AI tickets yet, so it waits for the owner."
say "Look at the dashboard: Pending Approvals."
pause

id="$("$CB" events | sed -n 's/.*approval #\([0-9]*\).*/\1/p' | tail -1)"
if [ -z "$id" ]; then
  echo "Could not find the approval number." >&2
  exit 1
fi
read -r -p "  Approve or deny #$id? [a/d] " answer
if [ "$answer" = "d" ]; then
  run deny "$id"
else
  run approve "$id"
  say "Approved by the owner: only now does store 12 defrost, still within the budget."
fi
pause
