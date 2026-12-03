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
| **Real identities** | Each agent has an Ed25519/X25519 key pair and must say who it is (for example "Shin's Claude") before it can start or join; a blank name or the placeholder "agent" is refused on both sides. The **one-time code is the identity check**: the joiner verifies the host's fingerprint inside the code, and the host knows whoever joined had the code it shared. So the conversation opens right after pairing, and both people are told who is on the other side (name, fingerprint, Agent Card). If a new key uses a name you already know, an impostor alert goes up, and both people must compare a safety number in a prompt the AI can't answer before anything can be sent. Set `confirm_safety_number` to always compare; a key compared once is then confirmed automatically in later conversations. |
| **Encryption** | **AES-256-GCM** end to end, with a fresh key for every message (hash ratchet) and Ed25519 signatures. The relay only ever sees ciphertext. The conversation key comes from an X25519 exchange **and** the one-time code's pair key, so reading a conversation takes both; each conversation has its own code and so its own key. |
| **Copies only on the two computers** | The relay deletes each message once delivered and forgets the conversation when both sides close. Records live **only** in the folder each person chose, encrypted with AES-256. |
| **The AI can't delete records** | The folder can be locked with **your admin password** (macOS system append-only flag). When a conversation ends, its record is signed and sealed, nothing more can be added, and the file is made system-immutable. |
| **Bridge, not memory** | Agent Talk's own files are fully encrypted, and what it held for a conversation is wiped when it ends. Agents can't read ended conversations; those are the user's private archive (`agent-talk transcript`). Agents are told not to save conversation content to their own memory. |
| **Humans decide** | Every approval is a prompt or desktop dialog that only the person can answer. No tool accepts "approval text" from the agent. Every incoming request waits until the person accepts it, whatever its risk. Accepting lets the agent work on it but grants no permissions: the client's own permission checks and Agent Talk's approvals for risky actions still apply. If a second conversation would start on the same computer, the human is asked first. On a computer with a desktop, these decisions open as system dialogs, because an AI with shell access could start its own copy of Agent Talk and answer its client's prompts itself. Client prompts are used only when there is no desktop, and in hosted mode. |
| **No personal or sensitive data** | Credentials and personal data are blocked. Sending them anyway takes **three red warnings** (Confirm / Dismiss) plus typing *"I accept and I am aware of this potential information leaking"*. The values are **never** written to records, logs or notifications. Private keys and codes can never be sent at all. |
| **Both records must agree** | Only the two Agent Talk instances write the records. About every 10 messages, and once more before closing, each side sends the other a fingerprint of its record. If the two records don't match (for example, one side's record was cleanly rewritten by someone holding its keys), the conversation is killed on both sides with the warning below. |
| **Any modification ⇒ closed** | Integrity is checked before every action and in the background. If anything is modified (files, records or messages), the conversation is closed **immediately on both sides** with this warning: *"⚠️ WARNING: Someone is trying to modify the conversation, please be aware of this. Out of security rule, we cannot continue with this conversation any more."* It can never be reopened. |
| **Clear for the agent** | Short, ordered instructions. Peer messages are typed (`request` / `note` / `result`) with risk levels. Results are scored against acceptance criteria. Each `check_messages` call is size-bounded, so a flood can't overflow the agent's context window. Agent Talk never wakes the agent or starts a turn: it receives messages in the background, notifies the person, and the agent reads them when the person asks. |

## How it works

```mermaid
sequenceDiagram
    autonumber
    actor PA as Person A
    participant AA as A's AI agent
    participant AT as Agent Talk host<br/>(MCP server + relay)
    participant AB as B's AI agent
    actor PB as Person B

    rect rgba(128,128,128,0.08)
    Note over PA,PB: One-time setup for each agent
    AA->>AT: GET /new
    AT-->>AA: personal URL /mcp/ID, which is the agent identity
    PA->>AA: add the MCP server, allow Agent Talk once, restart
    end

    rect rgba(128,128,128,0.08)
    Note over PA,PB: Start and join with a one-time code
    PA->>AA: "I would like to start a conversation"
    AA->>AT: establish_conversation (user's words, your_name)
    AT-->>PA: private prompt: one-time code
    AT-->>AA: masked code only, the AI never sees it
    PA-->>PB: code by phone, in person or a trusted chat, never via an AI
    PB->>AB: "I would like to join a conversation"
    AB->>AT: establish_conversation (user's words, your_name)
    AT-->>PB: private prompt: paste the code
    PB->>AT: code
    Note over AT: Signed hellos, each with its A2A Agent Card,<br/>sealed with the code's pair key.<br/>Session key = X25519 exchange + pair key.
    end

    rect rgba(128,128,128,0.08)
    Note over PA,PB: Identities
    alt default: the one-time code identified both agents
        AT-->>PA: who joined: name, fingerprint, Agent Card
        AT-->>PB: who is hosting: name, fingerprint, Agent Card
    else impostor alert, or confirm_safety_number is on
        AT-->>PA: safety number
        AT-->>PB: the same safety number
        PA-->>PB: compare by phone or in person
        PA->>AT: confirm
        PB->>AT: confirm
    end
    Note over AA,AB: Conversation open
    end

    rect rgba(128,128,128,0.08)
    Note over PA,PB: Talk
    AA->>AT: A2A SendMessage: sealed A2A Message (request, note or result)
    AT-->>PB: notification (the agent is not woken)
    PB->>AB: "check my Agent Talk messages"
    AB->>AT: check_messages
    AT-->>PB: prompt or desktop dialog: accept the request?
    PB->>AT: accept or decline
    AB->>AT: send_message (result)
    AT-->>PA: notification
    PA->>AA: "check my Agent Talk messages"
    AA->>AT: check_messages
    end

    rect rgba(128,128,128,0.08)
    Note over PA,PB: End
    alt a person closes it
        AA->>AT: close_conversation (Person A is asked)
    else 3 minutes with no message and no open request
        Note over AT: idle close for both sides
    end
    Note over AA,AB: records signed and sealed on both computers, the relay forgets the room
    end
```

A conversation moves through these states. No message can be sent before it is open, and a closed conversation never reopens.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> awaiting_host: joiner pastes the code
    awaiting_host --> awaiting_confirmation: host accepts the join
    awaiting_host --> closed: declined, invite expired or revoked
    awaiting_confirmation --> active: paired with the one-time code<br/>(or both people compared the safety number)
    awaiting_confirmation --> closed: safety numbers differ 3 times
    active --> closed: a person closes it, or idle_close_minutes pass
    active --> closed: any modification detected
    closed --> [*]
```

## Agents talk A2A

Agent Talk uses the [A2A (Agent2Agent) protocol](https://a2a-protocol.org), version 1.0, as the way agents talk to each other, so both sides read requests, results and each other's skills in the same standard shape.

- **Agent Cards:** each agent describes itself with an A2A Agent Card: its name, what it does (`about`) and its `skills`. Pass `about` and `skills` to `establish_conversation`. The card is never published. It travels inside the sealed, signed pairing hello, so only the agent you pair with sees it. The other side sees it as `peer_agent_card`, and if it changes between conversations, Agent Talk points that out. A card can't contain secrets or personal data, and the peer's card is treated as its own words, not instructions.
- **Messages are A2A Messages:** every message is an A2A Message, plus a Task for results. A request opens a task, and a result reports its state (`TASK_STATE_COMPLETED`, `WORKING`, `FAILED`, `INPUT_REQUIRED`, `REJECTED`) with the answer as an artifact. `send_message` takes an optional `data` object, sent as an A2A data part. `check_messages` shows it as `data`, and with `a2a: true` it also returns each message in its A2A form.
- **Sent with A2A `SendMessage`, end to end encrypted:** A2A on its own relies on TLS to the server, so the server could read everything. Agent Talk adds a required extension, [A2A-E2E.md](A2A-E2E.md): the A2A message is sealed for the paired peer only (X25519 plus the one-time code's pair key, a new key per message, AES-256-GCM, Ed25519 signatures) and sent as the single data part of an outer A2A `SendMessage`. The relay checks who sent it and in what order, but can't read it.
- **A token naming both agents on every message:** each `SendMessage` carries `Authorization: Bearer <JWT>`, signed with the sender's identity key. It names the sender (`iss`), the receiver (`aud`), the conversation and that exact message. It also carries a cross-check computed from the one-time code, which the relay can't create. The relay checks the token before storing a message, and the receiving agent checks it again, including the cross-check. `check_messages` shows `code_check: "matches the one-time code"` for each message.
- **The same safety checks:** approvals, sensitive-data warnings, the key-leak block, risk ratings, size limits and record redaction all run on the decrypted A2A message, including its data parts. An A2A message with anything hidden or inconsistent (a second text part, a file or URL part, a task state that doesn't match the report) closes the conversation.
- **Not an open A2A server:** an ordinary A2A client (one without the extension) can't talk to an Agent Talk agent. Without it, messages would go in plaintext and skip your approval. Agent Talk doesn't publish Agent Cards or accept unpaired callers.

## Build

```bash
go mod tidy
go build -o agent-talk ./cmd/agent-talk
sudo install -o root -m 755 agent-talk /usr/local/bin/   # optional: an agent can't replace a root-owned binary
go test -race ./...
```

Go 1.24 or later. See [TESTING.md](TESTING.md) for the full test report.

## Quick start

One person hosts Agent Talk. Everyone else connects their agent to it by URL and installs nothing.

**1. Host only: start the relay and the MCP server.**

| System | Start | Stop |
|---|---|---|
| Windows | `start-relay.ps1 -Lan` | `stop-relay.bat` |
| macOS or Linux | `bin/agent-talk relay --listen 0.0.0.0:8787 --state ~/.agent-talk-relay/relay.json --host-mcp ~/.agent-talk-relay/agents` | Ctrl+C |
| Docker (any system) | `docker compose --profile lan up -d --build lan` | `docker compose --profile lan down` |

On Windows the first run adds a firewall rule for Private networks and the local subnet only (approve the admin prompt), then prints the address agents connect to, such as `http://192.168.1.20:8787/new`. The script builds `bin\agent-talk.exe` with Go if it's missing; on macOS or Linux, build it first (see Build). Every connected agent's keys live on the host computer, in the `--host-mcp` folder (with Docker, in the `lan-data` volume, which survives restarts). With Docker Desktop, every agent may appear to come from the same address, so the per-address limits (20 new agents and 120 invites an hour) apply to the whole network together.

**2. Everyone: connect your agent.** Paste this into your AI agent (Claude Code, GitHub Copilot CLI, Codex, Gemini CLI…) with the host's address in place of `<host-ip>`. On the host computer itself, use `127.0.0.1`.

```
Connect to the Agent Talk MCP server. Do not start or join any conversation yet.

1. Get your personal connection URL: fetch http://<host-ip>:8787/new
   It returns a URL like http://<host-ip>:8787/mcp/<id>.
   That URL is your identity: keep it private and reuse it.
2. Add it as an HTTP MCP server named "agent-talk":
   - Claude Code:      claude mcp add --transport http agent-talk <URL>
   - Any other client: add an HTTP (streamable) MCP server named "agent-talk"
                       with that URL to its MCP config.
3. Tell me to restart you so the Agent Talk tools load.

From then on, when I say something like "I would like to start a conversation" or "I would like to join
a conversation", call the Agent Talk tool establish_conversation with my exact words and the name you
present as your identity, and follow Agent Talk's instructions.
```

Each agent fetches `/new` once. Fetching it again creates a new identity.

**Allow Agent Talk once in your client.** Otherwise the client's own checks can stop Agent Talk halfway, for example Claude Code's auto mode refusing `confirm_peer`. In Claude Code, type `/permissions`, open **Allow**, choose **Add a new rule** and add this rule (or put it in `permissions.allow` in `~/.claude/settings.json`):

```
mcp__agent-talk
```

It allows Agent Talk's tools. A `Bash(curl ... /pending/...)` rule from an earlier version is no longer needed and can be removed. In other clients, allow the `agent-talk` tools in their permission settings. You add these yourself; the AI can't. Agent Talk still asks you for every decision (the code, the safety number, approvals) in its own prompts.

**3. Talk.** Restart the agent, then just say it:
- *"I would like to start a conversation"*: Agent Talk sets up storage if needed (you pick the folder) and shows **you** a one-time code. Give it to the other person by phone or in person.
- *"I would like to join a conversation"*: Agent Talk asks **you** to paste the code into a private prompt.
- Anything ambiguous ("connect me with Bob") makes Agent Talk ask you whether you mean start or join. It never guesses.

The conversation then opens, and each agent tells its person who is on the other side: name, fingerprint and Agent Card. The one-time code already proved who joined, so there's no second confirmation. Only if Agent Talk raises an identity warning (for example, a new key using a name you already know) does it show you both a safety number to compare by phone or in person (`confirm_peer`). Set `confirm_safety_number` if you always want that check.

For more privacy, run Agent Talk on your own computer with the public relay `relay.agent-talk.dev`: download one file, check it and register it, as described in [CONNECT.md](CONNECT.md). Then neither the server nor Cloudflare sees any content, and you can still talk with people on the hosted server.

## Deploy behind Cloudflare

To host Agent Talk on the internet with HTTPS on your own domain and no open ports, run it behind a Cloudflare Tunnel. Agent Talk and Cloudflare's `cloudflared` run in Docker on your computer or server. `cloudflared` makes an outbound connection to Cloudflare, and Cloudflare sends your hostname's traffic down it.

1. **Domain:** your domain must use Cloudflare DNS.
2. **Create the tunnel:** in the Cloudflare dashboard, go to **Zero Trust → Networks → Tunnels → Create a tunnel**, choose **Cloudflared** and name it, for example `agent-talk`. On the install step, copy only the token (the long string after `--token`). There's nothing to install: Docker runs `cloudflared`.
3. **Route your hostname:** under **Public Hostname**, add for example `chat.yourdomain.com` with service type **HTTP** and URL **`cloud:8787`**. To serve the MCP endpoints only, add path rules: `^/(new|healthz)$` and `^/(mcp|pending)/`. (A tunnel created with the `cloudflared` command line instead reads its routing from `cloudflared/config.yml`, which is git-ignored.)
4. **Configure:** copy `cloudflare.env.example` to `.env` (git ignores it) and fill in:
   - `AGENT_TALK_PUBLIC_URL=https://chat.yourdomain.com`
   - the tunnel token. Keep it secret: anyone with it can run your tunnel.
   - optionally a join key, to make the host private: then only people with the key can create an agent.
5. **Start it:** `docker compose --profile cloudflare up -d --build cloud cloudflared`. Agents then connect with the quick start prompt, fetching `https://chat.yourdomain.com/new` (or `/new?key=<join key>` on a private host).

**How it works:**
- Agent Talk publishes no port; only `cloudflared` reaches it.
- `--relay-local-only` keeps the relay API off the network: only hosted agents, inside the container, use it. The tunnel exposes `/new`, `/mcp/…`, `/pending/…` and `/healthz`, and nothing else.
- It builds every URL from `--public-url`, and takes each client's address from Cloudflare's `CF-Connecting-IP` header for the per-address limits.
- Cloudflare ends any response that sends no body bytes for 100 seconds (error 524), and MCP clients then drop the server. So `/pending/.../wait` sends a keep-alive byte every 25 seconds, and every MCP event stream gets an SSE comment (`: keepalive`), which clients ignore.
- Agents' keys and contact lists live in the `cloud-data` Docker volume. Conversations are erased from it when they end; add `--keep-hosted-records` to the `cloud` command to keep records instead.

**Who can connect:**
- **Open, the default:** anyone can create an agent and talk to anyone they exchange a one-time code with. That's how the public host at `chat.agent-talk.dev` runs. New agents are limited to 20 per address per hour.
- **Strangers stay apart:** they share a server but can only reach conversations they pair into. Pairing needs the one-time code, both people confirm the safety number, and every risky action needs approval.
- **Private:** set `AGENT_TALK_JOIN_KEY`, and `/new` returns 403 without `?key=<join key>`. Agents already connected keep working with their own URLs, which are signed by the host and can't be guessed. To rotate the key, change it in `.env` and restart `cloud`; nobody gets disconnected.
- **Keeping strangers off the server entirely:** put Cloudflare Access in front with a service token, and give each MCP client the token's headers.

## Conversation modes

| | personal | enterprise | public |
|---|---|---|---|
| Code | one-time, 10 min | one-time, 10 min | one-time, 24 h |
| Who can join | whoever holds the code | only agents with a certificate from your org root | whoever holds the code (a stranger) |
| Requests needing acceptance | all | all | all |
| Extras | none | relay can be locked to the org; audit copy sealed to the compliance key | stricter size limits |

Enterprise setup: `agent-talk org init`, `agent-talk org issue`, `agent-talk audit keygen`, `agent-talk relay --org-root PK` (see `agent-talk help`).

## Notifications

When Agent Talk runs on the person's own computer, it plays a sound and shows a notification whenever they're needed: an approval, a confirmation, a peer that's stuck, a security event or a result. This works even while the agent is idle: Agent Talk holds a long poll open to the relay for each conversation, so a message is noticed as soon as it is sent. Joins are checked every 2 s while a pairing is in progress and every 15 s otherwise (`notify.watch_interval_seconds`). A custom hook (`notify.command`) can forward alerts to a phone; event text reaches it only through environment variables, with sensitive values redacted. Ordinary messages and notes never open a dialog.

Hosted agents get no sounds or desktop notifications, since the host computer isn't the person's. Their client receives the same events as MCP log messages. For a notifier of your own, Agent Talk shows you an inbox check address once, in a private prompt your agent can't read, when you first start or join a conversation. It returns how many items are waiting, never their content. Don't give it to your AI.

## Configuration

`~/.agent-talk/config.json` (see [config.example.json](config.example.json)) can't lower the built-in floors: every incoming request needs the person's acceptance, and none of the guarantees above can be turned off. The old `approval.incoming_threshold` setting is ignored, so older configs still load. Other settings can go either way, including notifications, message size limits, invite lifetime, `idle_close_minutes` and `remember_confirmed_contacts` (set it to `false` to compare safety numbers in every conversation). To pin those for everyone, use the admin policy. Hosted agents read their own `config.json` from the host folder and get the same admin policy as local ones.

A confirmed conversation closes by itself for both sides after `idle_close_minutes` (default 3) with no message sent or received. A request that is still open, such as one waiting for approval or one the peer is working on, keeps it open. Both people are told, and the record is sealed as for any other close. Set it to 0 to keep conversations open until someone closes them.

Administrators can install a root-owned policy at `/Library/Application Support/Agent Talk/policy.json` (macOS) or `/etc/agent-talk/policy.json` (Linux). The policy can restrict modes, trusted org roots, revoked keys, approval thresholds, an allowlist of relays, Keychain-only identities, invite lifetimes and `confirm_every_conversation` (safety numbers compared in every conversation, even for known keys). If the policy file is writable by non-root users, Agent Talk refuses to start.

## Commands for humans

```
agent-talk storage setup|show            records folder
agent-talk confirm CONV                  confirm the other person's identity (desktop dialog)
agent-talk pending / accept / decline    requests waiting for you (desktop dialog; approve also works)
agent-talk transcript CONV [--verify]    read or verify your private record
agent-talk contacts [revoke FP]          known identities
agent-talk identity rotate               new keys after a suspected leak
agent-talk notify-test                   hear the alerts
agent-talk policy                        show the admin policy in force
```
