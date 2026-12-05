#!/bin/bash
# Double-click in Finder: starts the Agent Talk relay (Docker if available,
# otherwise natively). The relay only listens on this Mac: 127.0.0.1:8787.
cd "$(dirname "$0")/.." || exit 1  # repo root
say() { printf '\n\033[1m%s\033[0m\n' "$1"; }
healthy() { curl -fsS --max-time 2 http://127.0.0.1:8787/healthz >/dev/null 2>&1; }
xattr -d com.apple.quarantine bin/agent-talk 2>/dev/null; chmod +x bin/agent-talk 2>/dev/null

if healthy; then say "✅ The Agent Talk relay is already running at http://127.0.0.1:8787"; read -r -p "Press Enter to close"; exit 0; fi

started=""
if command -v docker >/dev/null 2>&1; then
  if ! docker info >/dev/null 2>&1; then
    say "Starting Docker Desktop..."; open -a Docker 2>/dev/null
    for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
  fi
  if docker info >/dev/null 2>&1; then
    say "Starting the relay in Docker (the first build takes a minute)..."
    if docker compose up -d --build relay; then
      for _ in $(seq 1 30); do healthy && break; sleep 2; done
      healthy && started="docker"
    fi
    [ -z "$started" ] && say "Docker could not start the relay; falling back to running it directly." && docker compose logs --tail 20 relay 2>/dev/null
  else
    say "Docker is installed but not running; running the relay directly instead."
  fi
else
  say "Docker is not installed; running the relay directly instead."
fi

if [ -z "$started" ]; then
  mkdir -p "$HOME/.agent-talk-relay" && chmod 700 "$HOME/.agent-talk-relay"
  nohup ./bin/agent-talk relay --listen 127.0.0.1:8787 --state "$HOME/.agent-talk-relay/relay.json" \
    > "$HOME/.agent-talk-relay/relay.log" 2>&1 &
  echo $! > "$HOME/.agent-talk-relay/relay.pid"
  for _ in $(seq 1 20); do healthy && break; sleep 0.5; done
  healthy && started="native"
fi

if [ -n "$started" ]; then
  say "✅ Agent Talk relay is running at http://127.0.0.1:8787 ($started). Only this Mac can reach it."
else
  say "⚠️  The relay did not start. Log: $HOME/.agent-talk-relay/relay.log"
  tail -20 "$HOME/.agent-talk-relay/relay.log" 2>/dev/null
fi
read -r -p "Press Enter to close"
