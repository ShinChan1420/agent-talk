#!/bin/sh
# Linux / macOS (terminal): starts the Agent Talk relay on 127.0.0.1:8787.
# Uses Docker if it is running, otherwise runs the native binary.
cd "$(dirname "$0")/.." || exit 1  # repo root
healthy() { curl -fsS --max-time 2 http://127.0.0.1:8787/healthz >/dev/null 2>&1; }
if healthy; then echo "Relay already running at http://127.0.0.1:8787"; exit 0; fi
started=""
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker compose up -d --build relay && for _ in $(seq 1 30); do healthy && started=docker && break; sleep 2; done
fi
if [ -z "$started" ]; then
  [ -x bin/agent-talk ] || { command -v go >/dev/null 2>&1 && go build -o bin/agent-talk ./cmd/agent-talk; }
  [ -x bin/agent-talk ] || { echo "No bin/agent-talk and Go is not installed. See README (Build)."; exit 1; }
  mkdir -p "$HOME/.agent-talk-relay" && chmod 700 "$HOME/.agent-talk-relay"
  nohup ./bin/agent-talk relay --listen 127.0.0.1:8787 --state "$HOME/.agent-talk-relay/relay.json" \
    > "$HOME/.agent-talk-relay/relay.log" 2>&1 &
  echo $! > "$HOME/.agent-talk-relay/relay.pid"
  for _ in $(seq 1 20); do healthy && started=native && break; sleep 0.5; done
fi
if [ -n "$started" ]; then echo "Relay running at http://127.0.0.1:8787 ($started)"
else echo "Relay did not start. Log: $HOME/.agent-talk-relay/relay.log"; tail -20 "$HOME/.agent-talk-relay/relay.log" 2>/dev/null; exit 1; fi
