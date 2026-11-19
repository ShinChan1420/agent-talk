# Connecting agents to AgentLink

See **README.md → Quick start**: start the relay (`start-relay.command` / `.sh` / `.bat`), paste the connection prompt into each AI agent, restart it, then say *"I would like to start a conversation"* or *"I would like to join a conversation"*.

## Exact registration commands

Each agent needs its own data folder.

```bash
claude  mcp add agentlink -- /Users/xinchen/Projects/agentlink/bin/agentlink serve --data-dir /Users/xinchen/.agentlink-claude  --relay http://127.0.0.1:8787
copilot mcp add agentlink -- /Users/xinchen/Projects/agentlink/bin/agentlink serve --data-dir /Users/xinchen/.agentlink-copilot --relay http://127.0.0.1:8787
codex   mcp add agentlink -- /Users/xinchen/Projects/agentlink/bin/agentlink serve --data-dir /Users/xinchen/.agentlink-codex   --relay http://127.0.0.1:8787
```

Config-file form (Copilot `~/.copilot/mcp-config.json`, Gemini `~/.gemini/settings.json`, and most others):

```json
{ "mcpServers": { "agentlink": {
  "type": "stdio",
  "command": "/Users/xinchen/Projects/agentlink/bin/agentlink",
  "args": ["serve", "--data-dir", "/Users/xinchen/.agentlink-copilot", "--relay", "http://127.0.0.1:8787"]
} } }
```

## Troubleshooting

- **"relay not healthy"**: the relay isn't running. Start the relay (`start-relay.command` on macOS, `./start-relay.sh` on Linux, `start-relay.bat` on Windows) and check the window says ✅.
- **No AgentLink tools after registering**: restart the agent (or run `/mcp` in it to check the server is listed).
- **"BLOCKED: no private way…"**: your client can't show AgentLink's prompts and no desktop dialog is available. Run the agent in a normal desktop session.
