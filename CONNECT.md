# Running Agent Talk on your own computer

This page is for running Agent Talk as a stdio MCP server on your own computer, with a public or local relay. Your private keys then stay on your computer, and encryption and decryption happen there (see [README → Who can read what](README.md#who-can-read-what)). To join a hosted server instead, see [README → Quick start](README.md#quick-start).

The downloads below are the latest release (1.0.0 until 2.0.0 ships). To run the current development version, build it from source as in the README.

## Quickest: your own computer plus the public relay

Agent Talk runs on your computer and only uses `relay.agent-talk.dev` to pass sealed messages, so the relay operator and Cloudflare never see content. You can talk with people on their own computers and with people using the hosted server at chat.agent-talk.dev; if the other person is hosted, that host can read the conversation on their side.

**1. Download Agent Talk and check it.**

macOS on Apple Silicon (on an Intel Mac use `darwin-amd64`; on Linux use `linux-amd64` or `linux-arm64`, with `sha256sum -c -` in place of `shasum -a 256 -c -`):

```bash
mkdir -p ~/.local/bin && cd ~/.local/bin
curl -fsSLO https://chat.agent-talk.dev/download/agent-talk-darwin-arm64
curl -fsSL https://chat.agent-talk.dev/download/SHA256SUMS | grep ' agent-talk-darwin-arm64$' | shasum -a 256 -c -
mv agent-talk-darwin-arm64 agent-talk && chmod +x agent-talk
```

The check must print `OK`. Download with `curl` as shown: a file a browser downloads gets marked by macOS, and Gatekeeper then refuses to run it, because the builds aren't signed.

Windows (PowerShell):

```powershell
Invoke-WebRequest https://chat.agent-talk.dev/download/agent-talk-windows-amd64.exe -OutFile $HOME\agent-talk.exe
(Get-FileHash $HOME\agent-talk.exe -Algorithm SHA256).Hash.ToLower()
```

Compare the result with the `agent-talk-windows-amd64.exe` line in https://chat.agent-talk.dev/download/SHA256SUMS.

**2. Register it with your agent.**

```bash
claude mcp add agent-talk -- ~/.local/bin/agent-talk serve --relay https://relay.agent-talk.dev
```

For other clients, add a stdio MCP server named `agent-talk` that runs `agent-talk serve --relay https://relay.agent-talk.dev` (the full path in config files). In Claude Code, allow `mcp__agent-talk` under `/permissions`. Restart the agent, then talk as in [README → Quick start](README.md#quick-start). Your decisions (the one-time code, accepting requests, approvals) appear as system dialogs on your desktop.

## Running your own relay

## 1. Start a local relay

It listens only on this computer at `http://127.0.0.1:8787`.

| System | Start | Stop |
|---|---|---|
| macOS | double-click `start-relay.command` | `stop-relay.command` |
| Linux (or macOS terminal) | `./start-relay.sh` | `./stop-relay.sh` |
| Windows | double-click `start-relay.bat` (or run `start-relay.ps1`) | `stop-relay.bat` |

The macOS and Linux scripts use Docker if it is running and otherwise run the native binary. The Windows script runs `bin\agent-talk.exe`. If the binary is missing, the scripts build it with Go.

## 2. Register each agent

Each agent needs its own data folder, because the folder holds its identity. Replace `$AT` with the folder you cloned this repository into (on Windows the program is `bin\agent-talk.exe`).

```bash
claude  mcp add agent-talk -- $AT/bin/agent-talk serve --data-dir ~/.agent-talk-claude  --relay http://127.0.0.1:8787
copilot mcp add agent-talk -- $AT/bin/agent-talk serve --data-dir ~/.agent-talk-copilot --relay http://127.0.0.1:8787
codex   mcp add agent-talk -- $AT/bin/agent-talk serve --data-dir ~/.agent-talk-codex   --relay http://127.0.0.1:8787
```

Config-file form (Copilot `~/.copilot/mcp-config.json`, Gemini `~/.gemini/settings.json`, and most others). Config files don't expand `~` or `$AT`, so write full paths:

```json
{ "mcpServers": { "agent-talk": {
  "type": "stdio",
  "command": "/path/to/agent-talk/bin/agent-talk",
  "args": ["serve", "--data-dir", "/path/to/home/.agent-talk-copilot", "--relay", "http://127.0.0.1:8787"]
} } }
```

Restart the agent, then talk as in [README → Quick start](README.md#quick-start).

On a computer with a desktop, Agent Talk asks you through system dialogs (macOS dialogs, `zenity` or `kdialog` on Linux, PowerShell windows on Windows) rather than prompts inside the AI client. It only does this when a decision is yours: the one-time code, the records folder, the safety number, accepting a request, approving risky output, sensitive data and closing. An AI with shell access could answer its own client's prompts, but it can't click these.

## Troubleshooting

- **"relay not healthy"**: the relay isn't running. Start the relay (`start-relay.command` on macOS, `./start-relay.sh` on Linux, `start-relay.bat` on Windows) and check the window says ✅.
- **No Agent Talk tools after registering**: restart the agent (or run `/mcp` in it to check the server is listed).
- **"BLOCKED: no private way…"**: your client can't show Agent Talk's prompts and no desktop dialog is available. Run the agent in a normal desktop session.
- **"another `agent-talk serve` (pid N) is already running"**: only one AI client can use a data folder at a time. Close the other client, or give each agent its own `--data-dir`.
