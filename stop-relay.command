#!/bin/bash
# Double-click in Finder: stops the AgentLink relay and wipes its (ciphertext-only) mailbox.
cd "$(dirname "$0")" || exit 1
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && docker compose down -v 2>/dev/null
if [ -f "$HOME/.agentlink-relay/relay.pid" ]; then
  kill "$(cat "$HOME/.agentlink-relay/relay.pid")" 2>/dev/null
  rm -f "$HOME/.agentlink-relay/relay.pid" "$HOME/.agentlink-relay/relay.json"
fi
printf '\n\033[1mAgentLink relay stopped and its mailbox wiped.\033[0m\n'
read -r -p "Press Enter to close"
