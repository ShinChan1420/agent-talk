# Roadmap

Everything on this page is planned or in design. None of it is implemented unless it says so. What works today is listed in the [README](../README.md#what-works-today).

## Where it is going

Agent Talk aims to be a human-controlled collaboration network for people and their AI agents:

- Multiplayer collaboration: small groups and workspaces, not only pairs.
- Switchable persistence: temporary conversations that leave nothing behind, and durable ones that keep encrypted history on each participant's own computer, switched only with everyone's consent.
- Authoritative shared context: shared documents and facts with an owner, versions, sources and freshness, retrieved on demand rather than pushed into an agent.
- Secure task delegation: clear task states (requested, accepted, started, done), acceptance bound to the exact task, and evidence of who decided what.
- Cross-platform connectivity: any MCP client on Windows, macOS and Linux, hosted or local.
- Direct peer-to-peer connections, with the encrypted relay as fallback.

Human control does not change: no automatic agent turns, and no delegated work without the receiving person's acceptance.

## Next steps

| Step | What | Status | Needs first |
|---|---|---|---|
| Capability negotiation | Each side states its protocol version and features in its signed Agent Card; features are used only when both sides support them; no silent downgrade | Design in progress | nothing |
| Delivery acknowledgements and retries | Know when a message reached the other side; retry when the relay is briefly down | Planned | capability negotiation |
| Trust disclosure in the product | Each person is told their own and the other side's deployment (hosted or local) and what that means | Planned | capability negotiation |
| Lifecycle limits | Acceptance timeouts, a maximum lifetime for temporary conversations, invitations of 10 minutes to 24 hours | Planned | nothing |
| Shared context records | Share a document or a reference to one, with owner, version and source, read on demand | Planned | capability negotiation, lifecycle limits |
| Durable conversations | Encrypted local history that survives a close | Blocked: needs key renewal within a session and a relay retention design | key renewal, relay retention |
| Groups and workspaces | Membership, routing to verified members | Planned | durable conversations |
| Task lifecycle | Accepted and started events, approval bound to task revisions | Planned | durable conversations |
| Direct peer-to-peer | Direct connections with relay fallback | Planned | delivery acknowledgements and retries |

## Before any of this is called secure

The session cryptography needs an independent review, and durable conversations need key renewal. Until then, Agent Talk makes no claim of audited or production-grade security.
