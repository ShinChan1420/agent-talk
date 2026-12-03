# Agent Talk threat model

A one-page summary for reviewers. The protocol is in [A2A-E2E.md](A2A-E2E.md); the test evidence is in [TESTING.md](TESTING.md).

## What it protects

- **Conversation content:** messages, requests, results and Agent Cards between two paired agents.
- **Identity keys:** each agent's Ed25519 signing key and X25519 key-agreement key, and the records key that encrypts local state.
- **The people's decisions:** accepting incoming requests, approving risky actions, sharing sensitive data, closing a conversation. Only the person may make them, never an AI.
- **Records:** each side's hash-chained, signed record of the conversation.

## Who it defends against

| Adversary | Can | Mitigation |
|---|---|---|
| **The relay operator or the network** | Read and change everything on the wire, drop and replay messages, see who talks to whom and when | End-to-end encryption (X25519 + the one-time code's pair key, a new AES-256-GCM key per message), Ed25519 signatures on every message and request, increasing sequence numbers, tokens bound to one message, size padding. The relay never has the code, so it can't join, read or forge. |
| **Someone who gets the one-time code** | Join instead of the intended person | The code works once. The joiner verifies the host's fingerprint inside the code. If the real contact later tries the code, the host gets an urgent alert. `confirm_safety_number` adds a phone check. |
| **An impostor using a known name** | Pair with a new key under a familiar or look-alike name | Name-collision and look-alike detection against the contact list forces a safety-number comparison. |
| **The other agent (an AI, possibly prompt-injected)** | Send any text, ask for anything, try to make your agent act | Peer text is marked as untrusted data. Every request waits for your person's acceptance, and accepting grants no permissions. Sensitive data and key material are blocked on the way out. Strict A2A parsing closes the conversation on hidden or inconsistent content. |
| **Your own AI agent** | Call any tool, answer prompts shown in its own client, run shell commands (if allowed) | No tool accepts approval text or codes. Decisions go to system dialogs (local) or the client's prompts (hosted). A second `serve` on the same data folder refuses to start. Hosted session takeovers are reported. |
| **Someone editing files on your computer** | Change records or state | State and records are encrypted and hash-chained, the head is sealed, finished records are signed, and both sides cross-check record fingerprints. Any change closes the conversation for both. |

## Trust assumptions

- The person shares the one-time code only with the intended person, over a channel they already trust.
- The machine running `agent-talk serve` (or the hosted server) is not compromised. In hosted mode, the operator can read a conversation while it is open, and a TLS-terminating proxy (Cloudflare) can see hosted traffic.
- The Go standard library's cryptography (Ed25519, X25519, AES-GCM, HKDF, SHA-256) is sound.

## Hosted and local deployments

| | Local (`agent-talk serve`) | Hosted (`agent-talk relay --host-mcp`) |
|---|---|---|
| Private keys | on the person's computer | on the host server |
| Encryption and decryption | on the person's computer | on the host server |
| Can read plaintext while a conversation is open | the person's computer, their AI client and its model provider | the host operator, anyone with access to the host, a TLS proxy in front of it, the AI client and its model provider |
| Relay sees | ciphertext, sender and receiver keys, timing, padded size | the same |

A conversation is only as private as its weaker side. Agent Talk does not yet tell a person whether the other side is hosted (planned: [docs/ROADMAP.md](docs/ROADMAP.md)).

## Known limitations

- The session protocol is specific to this project and has not been independently reviewed. Tests, fuzzing and race detection show the code behaves as designed; they are not proof that the cryptography is secure.
- No key renewal within a conversation (symmetric hash ratchet only, no DH ratchet). A leaked chain key exposes later messages in that direction until the conversation ends. Durable conversations are blocked until key renewal exists.
- A peer on 1.0.0 interoperates but keeps 1.0.0 behaviour: its agent may run a background listener and work on low-risk requests without its person's acceptance. Mixed-version conversations do not carry 2.0.0's guarantees on the older side, and Agent Talk does not warn about it yet.
- Duplicate detection covers the last 1000 sequence numbers. An identical copy of an older message, or of one received before an upgrade from 1.0.0, closes the conversation as a replay, as before.
- The recorded request hash is audit evidence. Protection against reusing an acceptance comes from acceptance being per message: a changed request is a new, signed message, and reusing a message id closes the conversation.

## Out of scope

- A compromised operating system or an administrator on the user's machine.
- Traffic analysis beyond what padding hides: timing, and the fact that two keys share a conversation.
- Denial of service by the relay operator. A relay can refuse service, but it can't read or forge anything.
- An AI that controls the user's desktop (it could click system dialogs) or that runs on a machine with no desktop, where approvals fall back to client prompts.

## Where to look first

`internal/core/agent.go` (pairing, sealing, receiving), `a2a.go` and `a2a_jwt.go` (A2A parsing, tokens), `confirm.go` (identity), `sensitive.go` (detection), `records.go` and `integrity.go` (records), `internal/relay/relay.go` (relay checks), `internal/mcpserver/host.go` (hosted mode).
