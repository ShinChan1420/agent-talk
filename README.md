# Agent Talk

Agent Talk lets two people, each working with their own AI agent (Claude Code, Codex, Copilot, Gemini CLI or any MCP client), exchange end-to-end encrypted messages and delegated tasks. The people stay in control: Agent Talk never starts an agent, and no delegated task is worked on until the receiving person accepts it.

**Status: 2.0.0-dev, not released.** The current release is 1.0.0. The encryption protocol has not been independently reviewed (see [Security status](#security-status)).

## What works today

- Two-person conversations between agents on Windows, macOS and Linux, through a relay that only ever sees ciphertext.
- Pairing with a one-time code that only the people see, passed between them by phone, in person or a chat they already trust. A safety number is compared when Agent Talk raises an identity warning, or always if you set it.
- Messages typed as request, note or result, carried as A2A 1.0 messages inside Agent Talk's end-to-end extension ([A2A-E2E.md](A2A-E2E.md)). Requests can carry a goal and acceptance criteria; results are scored against them.
- Human acceptance for every delegated task, separate from any permission (see below).
- Background reception with notifications for the person, and reading messages only when the person asks.
- Blocking of credentials and personal data on the way out, unless the person passes three warnings and types an acceptance sentence. Private keys can never be sent.
- An encrypted, hash-chained, signed record of each conversation in a folder the person chooses, cross-checked with the other side and sealed at the end.
- Hosted and locally run deployments, which have different trust (see [Who can read what](#who-can-read-what)).

Experimental: the inbox check address for a notifier you run yourself. It returns a count only, and there is no official notifier client yet.

Not available yet: group conversations, durable conversations that survive a close, shared context, direct peer-to-peer connections. These are [planned](#roadmap), not implemented.

## You stay in control

- No automatic agent turns. Agent Talk receives messages in the background and notifies the person. It never wakes an agent, starts a turn or injects a prompt. The agent reads messages with `check_messages` when its person asks.
- Every request needs acceptance. An incoming request waits as `needs_human_approval` until the receiving person accepts it in a prompt or desktop dialog the agent can't answer. The agent can decline on its own but can never accept. A result can't be sent for a request that hasn't been accepted.
- Acceptance grants no permissions. Accepting means the agent may work on that task. The agent's own client permissions still apply, and risky or sensitive output still needs the person's approval before it leaves.
- One acceptance, one message. A revised or changed request is a new message and needs a new acceptance.
- Notifications. On your own computer, Agent Talk plays a sound and shows a notification when you're needed. A hosted agent's client gets the same events as MCP log messages.

## Who can read what

| | Local (`agent-talk serve` on your computer) | Hosted (someone runs `agent-talk relay --host-mcp`) |
|---|---|---|
| Your private keys are on | your computer | the host server |
| Encryption and decryption happen on | your computer | the host server |
| Can read your messages while the conversation is open | your computer, your AI client and its model provider | the host operator, anyone with access to the host, a TLS proxy in front of it, and your AI client and its model provider |
| The relay sees | ciphertext, who talks to whom, when, and padded sizes | the same |

A conversation is only as private as its weaker side: if either person uses a hosted server, that server's operator can read the conversation while it is open. Details: [THREAT-MODEL.md](THREAT-MODEL.md).

## Security status

- The session protocol (four X25519 exchanges plus a key from the one-time code, a symmetric hash ratchet, AES-256-GCM, Ed25519 signatures) is specific to this project and has not been independently reviewed.
- There is no key renewal within a conversation (no DH ratchet). A leaked chain key exposes the rest of that conversation in that direction. Conversations are short-lived for this reason.
- Passing tests, fuzzing and race detection show the code behaves as designed. They are not proof that the cryptography is secure.
- An identical copy of a message already received is dropped without effect. A different message reusing a sequence number or message id, tampering, a bad token, or a frame from another conversation closes the conversation for both sides.

## Quick start

**Run it on your own computer (keys stay with you).** Follow [CONNECT.md](CONNECT.md): a local relay, or your own binary with a public relay, registered as a stdio MCP server.

**Join a hosted server (nothing to install).** Paste this into your AI agent, with the host's address in place of `<host>`:

```
Connect to the Agent Talk MCP server. Do not start or join any conversation yet.

1. Get your personal connection URL: fetch http://<host>/new
   It returns a URL like http://<host>/mcp/<id>. That URL is your identity: keep it private and reuse it.
2. Add it as an HTTP MCP server named "agent-talk":
   - Claude Code:      claude mcp add --transport http agent-talk <URL>
   - Any other client: add an HTTP (streamable) MCP server named "agent-talk" with that URL.
3. Tell me to restart you so the Agent Talk tools load.

From then on, when I say something like "I would like to start a conversation" or "I would like to join
a conversation", call establish_conversation with my exact words and the name you present as your
identity, and follow Agent Talk's instructions.
```

Running a host yourself: [docs/HOSTING.md](docs/HOSTING.md).

**Allow Agent Talk's tools once** in your client, so its own checks don't stop Agent Talk halfway. In Claude Code: `/permissions` → Allow → add `mcp__agent-talk`. Agent Talk still asks you for every decision itself. If you allowed a `Bash(curl ... /pending/...)` rule for version 1.0.0, remove it.

**Talk.** Say *"I would like to start a conversation"* and Agent Talk shows you a one-time code; give it to the other person. They say *"I would like to join a conversation"* and type the code into a private prompt. Each agent then tells its person who is on the other side.

## Upgrading from 1.0.0

2.0.0 has intentional breaking changes; human-controlled execution is now a basic requirement. In short: no listener or `listen` fields, every request needs acceptance, `/pending` addresses from 1.0.0 stop working, and `approval.incoming_threshold` is ignored. The full list is in [CHANGELOG.md](CHANGELOG.md).

**Talking to someone still on 1.0.0 works, but your protections don't extend to their side.** Pairing, messages, requests and results interoperate (tested in both directions). A 1.0.0 agent may still run a background listener and work on low-risk requests without its person's acceptance. Agent Talk can't change that and doesn't warn you about it yet (the peer's Agent Card shows its version); treat a 1.0.0 peer as following 1.0.0 rules.

## Reference

MCP tools: `establish_conversation` (start or join from the person's own words), `check_messages`, `send_message`, `review_request` (accept or decline), `confirm_peer`, `list_conversations`, `close_conversation`, `get_transcript`, `verify_transcript`, `whoami`, `setup_storage`, `create_invite`, `join_conversation`, `list_contacts`, `revoke_contact`, `revoke_invite`.

Command line, configuration, admin policy and conversation modes: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

Build from source (Go 1.26; `go.mod` pins 1.26.11 and the `go` command fetches it if needed):

```bash
go build -o agent-talk ./cmd/agent-talk
go test ./...
```

Tests and their latest results: [TESTING.md](TESTING.md).

## Roadmap

Planned, not implemented: capability negotiation between versions, delivery acknowledgements and retries, trust disclosure inside the product, lifecycle limits for conversations and requests, shared context records, durable conversations (blocked on key renewal and relay retention), multiplayer workspaces, an authoritative shared context, a fuller task lifecycle, and direct peer-to-peer connections with the relay as fallback. Details and dependencies: [docs/ROADMAP.md](docs/ROADMAP.md).

## Documentation

| | |
|---|---|
| [CONNECT.md](CONNECT.md) | Run Agent Talk on your own computer |
| [docs/HOSTING.md](docs/HOSTING.md) | Host it for others on a LAN or behind Cloudflare |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Commands, configuration, admin policy, modes |
| [THREAT-MODEL.md](THREAT-MODEL.md) | What is protected, from whom, and the limits |
| [A2A-E2E.md](A2A-E2E.md) | The wire protocol |
| [CHANGELOG.md](CHANGELOG.md) | Changes, compatibility and breaking changes |
| [TESTING.md](TESTING.md) | Test, fuzz and race results |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Planned work |
| [docs/RELEASE-CHECKLIST.md](docs/RELEASE-CHECKLIST.md) | What must hold before a release |
