# Agent Talk

**A secure bridge between two people, each working through their own AI agent.** It's an MCP server written in Go. Agent Talk carries messages and remembers nothing for itself.

```
 Person A ── A's AI agent ── agent-talk (MCP) ══ AES-256, end to end ══ relay (forgets) ══ agent-talk (MCP) ── B's AI agent ── Person B
                               │                                                                            │
                       A's encrypted record                                                        B's encrypted record
                     (folder A chose; sealed at end)                                             (folder B chose; sealed at end)
```

## What it guarantees (built in; cannot be configured off)

| | |
|---|---|
| **Only two people** | Pairing uses a **one-time code**. The code is shown only to the human, never to the AI. It works once and is wiped after use. The other person pastes it into a prompt the AI can't see. |
| **Real identities** | Each agent has an Ed25519/X25519 key pair. Both sides see **both identity cards** (name, fingerprint, organisation). Nothing can be sent until **both humans** have confirmed: each sees the same safety number in a prompt the AI can't answer, they compare it by phone or in person, and each confirms it matches. Look-alike names and changed keys raise impostor alerts. |
| **Encryption** | **AES-256-GCM** end to end, with a fresh key for every message (hash ratchet) and Ed25519 signatures. The relay only ever sees ciphertext. |
| **Copies only on the two computers** | The relay deletes each message once delivered and forgets the conversation when both sides close. Records live **only** in the folder each person chose, encrypted with AES-256. |
| **The AI can't delete records** | The folder can be locked with **your admin password** (macOS system append-only flag). When a conversation ends, its record is signed and sealed, nothing more can be added, and the file is made system-immutable. |
| **Bridge, not memory** | Agent Talk's own files are fully encrypted, and what it held for a conversation is wiped when it ends. Agents can't read ended conversations; those are the user's private archive (`agent-talk transcript`). Agents are told not to save conversation content to their own memory. |
| **Humans decide** | Every approval is a prompt or desktop dialog that only the person can answer. No tool accepts "approval text" from the agent. Risky requests (deleting, money, credentials, deploys, prompt injection) wait for the human. If a second conversation would start on the same computer, the human is asked first. |
| **No personal or sensitive data** | Credentials and personal data are blocked. Sending them anyway takes **three red warnings** (Confirm / Dismiss) plus typing *"I accept and I am aware of this potential information leaking"*. The values are **never** written to records, logs or notifications. Private keys and codes can never be sent at all. |
| **Both records must agree** | Only the two Agent Talk instances write the records. About every 10 messages, and once more before closing, each side sends the other a fingerprint of its record. If the two records don't match (for example, one side's record was cleanly rewritten by someone holding its keys), the conversation is killed on both sides with the warning below. |
| **Any modification ⇒ closed** | Integrity is checked before every action and in the background. If anything is modified (files, records or messages), the conversation is closed **immediately on both sides** with this warning: *"⚠️ WARNING: Someone is trying to modify the conversation, please be aware of this. Out of security rule, we cannot continue with this conversation any more."* It can never be reopened. |
| **Clear for the agent** | Short, ordered instructions. Peer messages are typed (`request` / `note` / `result`) with risk levels. Results are scored against acceptance criteria. Each `check_messages` call is size-bounded, so a flood can't overflow the agent's context window. While a conversation is open, the agent keeps a background listener that polls every 5 seconds, so nobody has to tell it to check messages. |

## Build

```bash
go mod tidy
go build -o agent-talk ./cmd/agent-talk
sudo install -o root -m 755 agent-talk /usr/local/bin/   # optional: an agent can't replace a root-owned binary
# (a ready-built Apple Silicon binary is included at bin/agent-talk)
go test -race ./...
```

Go 1.24 or later. See [TESTING.md](TESTING.md) for the full test report.

## Quick start (one computer: macOS, Linux or Windows)

**1. Start the relay.** It listens only on this computer at `http://127.0.0.1:8787`.

| System | Start | Stop |
|---|---|---|
| macOS | double-click `start-relay.command` | `stop-relay.command` |
| Linux (or macOS terminal) | `./start-relay.sh` | `./stop-relay.sh` |
| Windows | double-click `start-relay.bat` (or run `start-relay.ps1`) | `stop-relay.bat` |

The macOS and Linux scripts use Docker if it is running and otherwise run the native binary. The Windows script runs `bin\agent-talk.exe`. If the binary is missing, the scripts build it with Go. To build by hand: `go build -o bin/agent-talk ./cmd/agent-talk` (add `.exe` on Windows), or cross-compile with `GOOS=linux|windows|darwin GOARCH=amd64|arm64`.

**2. Connect each AI agent to the MCP server:** paste this prompt into the agent (Claude Code, GitHub Copilot CLI, Codex, Gemini CLI…). It only tells the agent where the MCP server is; it doesn't start anything.

```
Connect yourself to the Agent Talk MCP server on this Mac. Do not start or join any conversation yet.

The Agent Talk MCP server is a local stdio server:
  command: /Users/xinchen/Projects/agent-talk/bin/agent-talk
  args:    serve --data-dir /Users/xinchen/.agent-talk-<your-client-name> --relay http://127.0.0.1:8787
Use a data-dir that is unique to you (for example .agent-talk-claude, .agent-talk-copilot, .agent-talk-codex),
because the folder holds your own identity.

1. Register it under the name "agent-talk" with your own client's MCP command, for example:
   - Claude Code:        claude mcp add agent-talk -- <command> <args>
   - GitHub Copilot CLI: copilot mcp add agent-talk -- <command> <args>
   - Codex CLI:          codex mcp add agent-talk -- <command> <args>
   - Gemini CLI:         gemini mcp add agent-talk <command> <args>
   - Any other client:   add a stdio MCP server with that command and args to its MCP config file.
2. Check the relay: run  <command> healthcheck http://127.0.0.1:8787
   If it fails, tell me to start the relay (start-relay.command, start-relay.sh or start-relay.bat in the agent-talk folder) (registering still works).
3. Tell me to restart you so the Agent Talk tools load. Nothing else is needed: Agent Talk creates your
   identity itself the first time you establish a conversation.

From then on, when I say something like "I would like to start a conversation" or "I would like to join
a conversation", call the Agent Talk tool establish_conversation with my exact words and the name you
present as your identity, and follow Agent Talk's instructions.
```

**3. Talk.** Restart the agent, then just say it:
- *"I would like to start a conversation"*: Agent Talk sets up storage if needed (you pick the folder) and shows **you** a one-time code. Give it to the other person by phone or in person.
- *"I would like to join a conversation"*: Agent Talk asks **you** to paste the code into a private prompt.
- Anything ambiguous ("connect me with Bob") makes Agent Talk ask you whether you mean start or join. It never guesses.

Agent Talk then shows each of you a safety number in a private prompt (`confirm_peer`). Call or meet, check that both screens show the same number, and confirm. The conversation opens once you have both confirmed.

## Share one relay on your network

On Windows, `start-relay.ps1 -Lan` serves the relay to your local network and also hosts the MCP server over HTTP, so other computers connect by URL with nothing installed. The first run adds a firewall rule for Private networks and the local subnet only (approve the admin prompt). The script prints the address agents fetch their URL from, such as `http://192.168.1.20:8787/new`. On macOS or Linux, run `agent-talk relay --listen 0.0.0.0:8787 --host-mcp ~/.agent-talk-relay/agents` yourself.

Paste this into each agent, with the relay computer's address filled in:

```
Connect to the Agent Talk MCP server. Do not start or join any conversation yet.

1. Get your personal connection URL: fetch http://<relay-ip>:8787/new
   It returns a URL like http://<relay-ip>:8787/mcp/<id>. That URL is your identity: keep it private and reuse it.
2. Add it as an HTTP MCP server named "agent-talk":
   - Claude Code:  claude mcp add --transport http agent-talk <URL>
   - Any other client: add an HTTP (streamable) MCP server named "agent-talk" with that URL to its MCP config.
3. Tell me to restart you so the Agent Talk tools load.

From then on, when I say something like "I would like to start a conversation" or "I would like to join
a conversation", call the Agent Talk tool establish_conversation with my exact words and the name you
present as your identity, and follow Agent Talk's instructions.
```

Fetching `/new` again creates a new identity, so each agent fetches it once. Hosted agents' keys live on the relay computer, in the `--host-mcp` folder.

## Conversation modes

| | personal | enterprise | public |
|---|---|---|---|
| Code | one-time, 10 min | one-time, 10 min | one-time, 24 h |
| Who can join | whoever holds the code | only agents with a certificate from your org root | whoever holds the code (a stranger) |
| Requests needing approval | medium risk and up | medium risk and up | **all** |
| Extras | none | relay can be locked to the org; audit copy sealed to the compliance key | stricter size limits |

Enterprise setup: `agent-talk org init`, `agent-talk org issue`, `agent-talk audit keygen`, `agent-talk relay --org-root PK` (see `agent-talk help`).

## Notifications

The person's computer plays a sound and shows a notification whenever they're needed: an approval, a confirmation, a peer that's stuck, a security event or a result. This works even while the agent is idle (background check every 15 s). A custom hook (`notify.command`) can forward alerts to a phone; event text reaches it only through environment variables, with sensitive values redacted.

## Configuration

`~/.agent-talk/config.json` (see [config.example.json](config.example.json)) can only make things **stricter**. Administrators can install a root-owned policy at `/Library/Application Support/Agent Talk/policy.json` (macOS) or `/etc/agent-talk/policy.json` (Linux). The policy can restrict modes, trusted org roots, revoked keys, approval thresholds, an allowlist of relays, Keychain-only identities and invite lifetimes. If the policy file is writable by non-root users, Agent Talk refuses to start.

## Commands for humans

```
agent-talk storage setup|show            records folder
agent-talk confirm CONV                  confirm the other person's identity (desktop dialog)
agent-talk pending / approve / decline   requests waiting for you (desktop dialog)
agent-talk transcript CONV [--verify]    read or verify your private record
agent-talk contacts [revoke FP]          known identities
agent-talk identity rotate               new keys after a suspected leak
agent-talk notify-test                   hear the alerts
agent-talk policy                        show the admin policy in force
```

## Honest limits

- **Your computer:** anyone with your admin password, or malware you authorise, can remove the OS locks and act as you. Use FileVault, keep macOS updated, and never click "Always Allow" for the Agent Talk keychain item.
- **Metadata:** the relay sees which two keys talk, when, and message sizes, but never content. Run your own relay.
- **Not yet reviewed:** the cryptographic design uses standard primitives but has **not** been reviewed independently. Get a review before using it for high-stakes data.
- **Detection isn't perfect:** sensitive-data detection is pattern-based. It is deliberately strict, but it can miss unusual formats.
- **Tested with stand-ins:** native macOS dialogs, the Keychain and `chflags` were tested with stand-ins; real Claude Code, Codex and Gemini clients weren't exercised. See TESTING.md.
- **Windows and Linux:** supported (CI builds and tests on all three systems). Desktop approval dialogs use PowerShell on Windows and `zenity` or `kdialog` on Linux (a desktop session is needed). On Windows the OS-level record lock isn't applied; records are still encrypted and sealed. On Linux the lock uses `chattr` through `pkexec` and needs an ext4-style filesystem. Keychain identity storage (`identity.storage: keychain`) is macOS-only; Windows and Linux use the file identity (mode 0600). Windows and Linux dialogs and notifications were not tested on real desktops. Only the cross-compile and the unit tests were checked.
