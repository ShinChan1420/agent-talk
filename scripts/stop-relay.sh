#!/bin/sh
# Linux / macOS (terminal): stops the relay and wipes its ciphertext mailbox.
cd "$(dirname "$0")/.." || exit 1  # repo root
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && docker compose down -v 2>/dev/null
if [ -f "$HOME/.agent-talk-relay/relay.pid" ]; then
  kill "$(cat "$HOME/.agent-talk-relay/relay.pid")" 2>/dev/null
  rm -f "$HOME/.agent-talk-relay/relay.pid" "$HOME/.agent-talk-relay/relay.json"
fi
echo "Relay stopped and mailbox wiped."
