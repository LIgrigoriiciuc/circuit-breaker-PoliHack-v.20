#!/usr/bin/env bash
# Shared helpers for the demo scripts. Not run by itself: the scenarios load it.
# Needs the gate running (docker compose up -d) and the cb tool built (cargo build -p cli).

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Find cb: on the PATH, or in the build folder.
if command -v cb >/dev/null 2>&1; then
  CB=cb
elif [ -x "$ROOT/target/debug/cb.exe" ]; then
  CB="$ROOT/target/debug/cb.exe"
elif [ -x "$ROOT/target/debug/cb" ]; then
  CB="$ROOT/target/debug/cb"
else
  echo "cb not found. Build it first:  cargo build -p cli" >&2
  exit 1
fi

# Is the gate up?
if ! "$CB" status >/dev/null 2>&1; then
  echo "The gate does not answer on http://127.0.0.1:3000" >&2
  echo "Start it with:  docker compose up -d   (Docker Desktop must be open)" >&2
  exit 1
fi

BOLD=$'\033[1m'; DIM=$'\033[2m'; RESET=$'\033[0m'

# Title of a scenario.
title() { echo; echo "${BOLD}=== $* ===${RESET}"; }

# What to say out loud.
say() { echo "${DIM}  say: $*${RESET}"; }

# Show the command, then run it.
run() { echo; echo "${BOLD}\$ cb $*${RESET}"; "$CB" "$@"; }

# Wait for Enter, so you can talk and point at the dashboard.
# Set DEMO_NO_PAUSE=1 to run straight through.
pause() {
  [ -n "$DEMO_NO_PAUSE" ] && return
  echo
  read -r -p "  [Enter to continue] " _
}

# Every scenario starts from a clean fleet, without background contractor work.
fresh() {
  "$CB" reset >/dev/null
  "$CB" normal off >/dev/null
}
