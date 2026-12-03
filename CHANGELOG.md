# Changelog

## 2.0.0-dev (unreleased)

Not released. Version 2.0.0 was chosen because the changes below are intentional breaking changes: human-controlled execution is now a fundamental product requirement.

### Changed

- Agent Talk never wakes an agent or starts a turn. The instructions, `whoami`, `establish_conversation` and `check_messages` no longer give agents a listen command or tell them to keep their turn open. Messages are still received in the background, and the person is notified.
- Every incoming request now waits for the person's acceptance, whatever its risk score. `review_request` takes `accept` (`approve` still works), and so does the CLI (`agent-talk accept`). Accepting lets the agent work on the request but grants no permissions. A result is refused until the request is accepted, including requests saved as `open` by 1.0.0.
- Acceptance covers one message. A revised or modified request is a new message and needs a new acceptance. The decision records the accepted message's ciphertext hash as audit evidence; nothing checks that hash yet.
- The hosted `/pending` endpoints serve the person's own notifier or a manual inbox check, not agents. The address is shown once, privately, in the same kind of prompt as the one-time code. Its token changed, so `/pending` URLs issued by 1.0.0 return 404.
- `approval.incoming_threshold` is no longer used. Configs and admin policies that still contain it load and ignore it.
- An identical, authenticated copy of a message already received is dropped without effect, instead of closing the conversation. A different message at a used sequence number, a reused message id, tampering, a bad or missing token and frames from another conversation still close it. A crash between receiving a message and saving state no longer makes the final record cross-check fail.

### Added

- `TestMixedVersionPairing` runs the current build against the 1.0.0 release in both roles.
- `FuzzIngestFrame` fuzzes message ingestion in a fixed, real paired session. In one mode it fuzzes the raw signature and token; in the other the harness signs and token-wraps each fuzzed frame, so sequence handling, the duplicate window, the sequence-reuse check and decryption get authenticated input. Only the genuine content is ever accepted, once.
- A CI job runs `go test -race -short ./...` on Linux. `-short` skips `TestMixedVersionPairing` and `TestRealProcesses`, which build and run separate binaries. The job has not run yet. CI checks out full history in the test job so the release tag is available.

### Compatibility with 1.0.0

- Wire protocol, pairing and records are unchanged; new record fields are optional. `TestMixedVersionPairing` covers pairing, notes, an accepted request with its result, and a clean close in both roles.
- Interoperating is not the same as equal security. A 1.0.0 peer keeps its own behaviour: its agent may still run a listener and work on low-risk requests without its person's acceptance. Agent Talk cannot change the other side and does not warn about it yet; capability negotiation (planned) will make the difference visible.
- Each hosted agent gets an update notice on its first tool call after the server starts (again after every restart), telling it to stop any listener. Listener URLs issued by 1.0.0 stop working.

### Breaking changes

These are intentional; human-controlled execution is now a basic requirement, so the release is 2.0.0:

- The `listen` fields are gone from tool output, and `client_setup` lists one permission rule instead of two.
- `/pending` addresses issued by 1.0.0 stop working.
- A workflow that relied on low-risk requests going straight to the agent now stops at the person's acceptance.
- `approval.incoming_threshold` is ignored.

The wire protocol, pairing, record format and config loading are unchanged.

### Documentation

- README rewritten for what works today, with planned work kept apart. Hosting, configuration and the roadmap moved to `docs/HOSTING.md`, `docs/CONFIGURATION.md` and `docs/ROADMAP.md`. THREAT-MODEL.md gained the hosted and local trust table and the known limitations.
