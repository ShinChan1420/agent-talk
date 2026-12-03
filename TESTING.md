# Agent Talk test report

Run on 2026-11-19, on a 2-vCPU Linux sandbox with Go 1.24. Every test also passes under `go test -race`.

```bash
go test -race ./...                                     # all functional + security tests
AGENT_TALK_LOAD=1 go test -run 'TestLoad$|TestLongConversation' -v ./internal/core
go test -run '^$' -bench . -benchmem ./internal/core    # micro-benchmarks
go test -run '^$' -fuzz '^FuzzRedact$' -fuzztime 30s ./internal/core   # one fuzzer at a time
```

**1.1.0-dev (2026-12-03, not released):** run on Windows 11 with Go 1.26.11. `go build`, `go vet` and `go test ./...` pass. Not yet run under `-race`: the new CI job runs it on Linux, and this machine has no C toolchain. New or changed tests: the retransmission case in `TestTamperReplayAndOutsiders`, `TestRefetchAfterCrashIsHarmless`, `TestReplayAndTamperStillClose` (six attacks), the revision step in `TestContractAndNotifications` (a revised request needs a new acceptance), `TestOldIncomingThresholdStillLoads`, `TestMixedVersionPairing`. Fuzzing on the same machine: `FuzzIngestFrame` (new: fixed paired session; fuzzed frames are served raw or signed and token-wrapped by the harness, then the genuine frame, then the fuzzed frame again; only the genuine content is accepted, exactly once, and rejected or duplicate frames leave the session unchanged; a probe confirmed the run reaches decryption, the sequence-reuse check, token rejection and the sequence-jump limit) 241k executions in 180 s; `FuzzA2AToken` 2.2M, `FuzzA2APayload` 2.4M, `FuzzVerifyRequest` 1.5M, `FuzzOpenSealed` 1.4M, `FuzzRelayHandler` 334k, 45 s each; 0 failures.

**Intermittent `internal/mcpserver` failure (found 2026-12-03).** `TestHostedAgentsConnectByURLAndPair` failed about once in 15 full-suite runs under load with `host_test.go:133: check_messages handed everything over, but {"pending":1}`. Cause: a test race, not a product bug. The joiner finishes pairing in the background, and its last pairing message could reach the host just after the host's `check_messages`; the human-facing count then rightly showed 1. The test now lets the joiner finish pairing first. `TestMCPStreamsKeepAlive` also stops at the third keep-alive instead of counting inside a fixed window.

**Release 1.0.0 (2026-11-25):** run on macOS with Go 1.26.11. `go test -race ./...` passes, with 110 top-level tests. The new tests are listed under "Added with the security fixes" below. The fuzzing figures are from 2026-11-24; the performance figures are from the 2026-11-19 run.

**Totals (2026-11-19 run):**
- 44 top-level tests pass (some, listed below, were extended afterwards). On top of those, there are 17 sub-cases: 7 ways of tampering with files and 10 malicious envelopes.
- 2 load tests are skipped by default.
- 6 fuzz targets ran, about 900,000 executions in total, with 0 failures.

## Functional

| Test | What it proves |
|---|---|
| `TestRealProcesses` | **Real binaries:** a real relay process over HTTP, plus two `agent-talk serve` processes over stdio driven by MCP clients. The full flow runs end to end: storage setup → one-time code → join → both humans confirm → request with acceptance criteria → human approval → result evaluated `meets_all_criteria` → sensitive-info consent → close → both records sealed and verified by the CLI → the relay holds nothing. |
| `TestMixedVersionPairing` | **Mixed versions:** builds the release named by `AGENT_TALK_BASELINE_REF` (default tag `1.0.0`) from a private clone, runs the relay from that release, and pairs it with the current build in both roles: notes both ways, a request the human accepts, a result, a close that seals both records. Needs a clone with tags (`git fetch --tags`; CI checks out full history). |
| `TestMCPFlow` | The same flow at the MCP level. A client with prompts and one without; BLOCKED paths; the code is never visible to the agent; identity cards; the red warnings; redaction. |
| `TestRecordsStayAlignedInANormalConversation` / `TestMisalignedRecordsKillTheConversation` | 50 honest messages: the records are cross-checked repeatedly and always agree, and the close is clean. An attacker with one side's keys rewrites that record so it still verifies locally (drops one received message): the next cross-check kills the conversation on both sides with the tamper warning. |
| `TestPersonalConversationEndToEnd` | Request, result and note on both sides; both transcripts complete and verifiable; the relay never sees plaintext and holds nothing after delivery. |
| `TestContractAndNotifications` | Criteria are enforced; partial results are scored; revisions inherit criteria; `needs_input` triggers urgent alerts; the background watcher alerts while the agent is idle. |
| `TestPublicModeSeparateRoomsAndStrictApproval` | Public codes are one-time too; each joiner gets a separate room; every request needs approval. |
| `TestEnterpriseCertificatesAndAudit` | Org certificates are required; foreign orgs are refused; the audit copy decrypts with the compliance key. |
| `TestRecordsFolderIsChosenByTheHuman` | No conversation before the human picks a folder; the agent can't pick it; the folder lock asks for the admin password; a redirected `storage.json` is refused. |
| `TestRecordsAreLocalEncryptedAndSealedAtTheEnd` | Records are AES-256 encrypted; another key can't read them; after the end nothing can be appended; the final signature verifies; finished records get the OS lock. |
| `TestAskBeforeASecondConversation` | A second conversation on the same computer needs the human's OK. |
| `TestOneTimeCodeNeverStoredInPlaintextAndWipedAfterUse` | The code never appears in plaintext anywhere (either computer or the relay) and is wiped after use. |
| `TestEstablishConversationFromPlainWords`, `TestClassifyIntent` | "I would like to start/join a conversation" works from plain words, including Chinese; the identity name is sent at establish time; ambiguous requests go to the human (or back to the agent as a question, never a guess); a code pasted into the AI chat is never used. |
| `TestInstructionsAreClearAndCompact` | Agent instructions are under 4 KB, list the workflow steps in order and mention the tools. |
| `TestCheckMessagesStaysWithinContextBudget` | A flood of 60 × 6 KB messages is delivered in bounded batches with `more_pending`. Nothing is lost and no call overflows the budget. |
| Bridge, not memory (in `TestRecordsAreLocalEncryptedAndSealedAtTheEnd`, `TestMCPFlow`) | The bridge's own files hold no readable body, subject, goal, criterion or peer name. Everything the bridge held for a conversation is wiped when it ends. Agents can't read an ended conversation (`get_transcript` refuses; only the user's CLI can). |

## Security

| Area | Tests |
|---|---|
| **Identity and pairing** | `TestMaliciousRelayCannotImpersonateHost` (a relay that also stole the code still can't impersonate the host), `TestImpostorWithLookalikeNameIsFlagged` (look-alike names using Cyrillic letters or digits), `TestMutualConfirmationGate` (nothing passes before both humans confirm the safety numbers match; a mismatch is refused; 3 mismatches close the conversation; an agent forcing its state to "active" gets the conversation closed), `TestInviteReservedForContact`, `TestPersonalCodeIsSingleUseAndSecretMatters`, `TestRevocationAndRotation`, `TestRelayRefusesRevokedKeys`, `TestKeychainStorage` |
| **Integrity: any modification closes the conversation immediately** | `TestAnyModificationClosesImmediatelyWithWarning` covers 7 cases: state file edited, a record byte flipped, a record line removed, a record line duplicated, the record rolled back to an older copy, the record deleted, the sealed head edited. In each case **both** sides close with the exact warning, an incident note is written, and the conversation can't be reopened. Also `TestIdleWatcherCatchesModification`, `TestTamperReplayAndOutsiders` (tampered ciphertext in transit, replayed messages, outsiders), `TestTamperingIsDetected`, `TestTranscriptTamperDetected` |
| **Malicious paired peer** | `TestMaliciousPeerEnvelopes` covers 10 malformed or out-of-protocol envelopes sent through the real encryption path. None crashes the receiver, and every out-of-protocol one closes the conversation. |
| **Human-only control** | No tool accepts approval text or a code from the agent (checked by schema). Approvals, confirmation, storage choice and closing all require a prompt or dialog. `TestSupervisionOfRiskyRequests` covers destructive, payment and prompt-injection requests. |
| **Sensitive information** | `TestSensitiveInformationRitualAndRedaction`: dismissing at warning 1, 2 or 3 → not sent; a wrong acceptance sentence (4 variants) → not sent; the full ritual → sent. Values never appear in either transcript, in notifications or in state files. Private keys can't be sent even with the full ritual. `TestSensitiveDetection` has 20 positive cases and roughly 18,000 negatives, including random safety numbers and fingerprints. `TestKeyMaterialCanNeverBeSent` blocks keys and codes in every encoding. |
| **Relay hardening** | `TestRelayAuthentication` (no auth, stale timestamp, altered path, swapped body, non-member key, method reuse), `TestRelayMessageRules` (sequence replay, cross-room replay, forged sender, malformed or oversized bodies, hello overwrite, path traversal), `TestRelayInviteRules` (50 wrong-token guesses don't use up the invite; single use; host-only listing), `TestRelayRateLimit` |
| **Config and policy** | `TestConfigCanOnlyTightenAndPolicyIsLocked`: the config can't loosen the built-in floors; the root-owned policy wins; a relay that isn't on the allowlist is refused; a policy file anyone can write stops Agent Talk from starting. `TestOldIncomingThresholdStillLoads`: a 1.0.0 config with `incoming_threshold` still loads; the setting is ignored because every request needs the person's acceptance (`TestPersonalConversationEndToEnd`, `TestMCPFlow`). |
| **Filesystem** | `TestFilePermissionsArePrivate`: every file is 0600 and every directory 0700. |
| **Notifications** | `TestNotifyCommandHookIsInjectionSafe`: peer text can't inject shell commands into the hook. |

### Added with the security fixes (2026-11-22)

| Area | Tests |
|---|---|
| **Desktop dialogs come first** | `TestDesktopDialogComesBeforeClientPrompts`: with a desktop available, a client that answers its own prompts never sees the code or a prompt. `TestLockDataDirOneServePerFolder`: a second `agent-talk serve` on the same data folder (a separate process) refuses to start. |
| **Dialog and notification injection** | `TestPowerShellPeerTextStaysData` (Windows only): peer text with ‘ ’ ‚ ‛ and `'` quotes, and `$( )`, comes back unchanged and runs nothing. `TestNoPeerTextInPowerShellSource`, `TestKdialogTextIsEscaped`, `TestValidName` (control characters, bidi overrides and over-long names are refused in hellos). |
| **Keys** | `TestKeyMaterialCanNeverBeSent` now also covers the records key and the 64-byte signing key. `TestRevocationAndRotation`: rotation replaces the records key, keeps the old one only for old records, and re-seals every state file. `TestRotationFinishesAfterCrash`: a rotation stopped half way is finished on the next start, and the old key no longer opens state. |
| **Hosted mode** | `TestHostedIDsMustBeIssuedByHost` (forged or unsigned ids create nothing; a per-address cap on new agents), `TestHostedAgentKeepsNameAcrossRestart`, `TestLoadConfigInAppliesPolicyAndKeepsName` (hosted agents get the admin policy), and a takeover warning in `TestHostedRestartedClientTakesOverAfterIdle`. |
| **Relay cleanup and limits** | `TestRelayForgetsIdleRooms`, `TestRelayDropsUnansweredJoins`, `TestRelayInviteCaps` (per key and per address). |
| **More secret formats** | `TestMoreSecretFormats`: GitLab, npm, PyPI, Hugging Face, SendGrid, Twilio, DigitalOcean, Shopify and Telegram tokens, `age` and PuTTY keys, Azure-style connection strings, and random-looking values in key/token/secret-named fields (JSON, env files, headers, YAML) are detected and redacted; commit hashes, SHA-256 sums, UUIDs, `max_tokens: 4096`, `tokenizer = BertTokenizerFast` and similar are not. Detection on 64 KB: 1.09 ms (was 0.77 ms). |
| **Local mode with the public relay** | `TestDownloadHandler` (only regular files in the folder; no listing, subfolders, hidden files or paths outside), `TestRelayLocalOnlyWithPublicHost` (the relay API answers on the relay hostname only). Checked live on 2026-11-24: the macOS build downloaded from chat.agent-talk.dev matched SHA256SUMS; `TestLiveRelay` (run with `AGENT_TALK_LIVE_RELAY=https://relay.agent-talk.dev`) paired two local agents, delivered a message with its code check, and closed, through Cloudflare; chat.agent-talk.dev still refuses the relay API. |
| **Message sizes padded** | `TestMessagesArePaddedToBuckets` (every ciphertext the relay holds is one of the bucket sizes; messages of 1 to 5,000 characters arrive unchanged, in both the A2A and the older format). |
| **A used code tried again** | `TestRelayCountsLateJoinTries` (the right code after the invite was used is counted; the joiner's own retry and a wrong code are not), `TestUsedCodeTriedAgainAlertsHost` (the real contact is told the code was already used; the host gets one urgent alert naming the agent it actually paired with). |
| **Hosted servers keep no records** | `TestEraseOnCloseKeepsNothing` (once a conversation ends and its last messages were handed over, its state, record, record index and invite are deleted; the contact list stays; the other side keeps its sealed record; pairing again works), `TestHostedAgentsKeepNoRecords` (the default for hosted agents, with a notice in `whoami`; `--keep-hosted-records` turns it off). |
| **Tokens naming both agents** | `TestA2ATokenRules` (wrong receiver, other conversation, other message, expired, other signer, `alg: none` and edited claims are refused; the receiver ignores expiry; the one-time-code cross-check fails without the code), `TestRelayA2ABearerToken` (the relay accepts a valid Bearer token, stores it with the message, and refuses the rest), `TestMessageTokensAndCodeCrossCheck` (messages report `code_check`; a missing token, or a cross-check made with the sender's key but without the code, closes the conversation). |
| **The one-time code identifies the peer** | `TestOneTimeCodeIdentifiesThePeer` (the conversation opens right after pairing with no confirmation prompt; a Chinese name pairs without a warning; an approval prompt shows "From: name · fingerprint (paired with your one-time code)" as information, with no safety number to compare). The look-alike impostor in `TestImpostorWithLookalikeNameIsFlagged` still needs a manual safety-number check. `list_conversations` now reports each paired conversation's status (it was always empty). |
| **Confirm a key once** (with `confirm_safety_number`) | `TestConfirmedKeyOpensNextConversationDirectly` (a second conversation between people who confirmed each other opens with no prompt, and the record says so), `TestOnlyTheSideThatConfirmedBeforeSkipsThePrompt`, `TestRenamedPeerMustBeConfirmedAgain`, `TestConfirmationRetriedAfterNetworkError` (a confirmation that failed to send is retried; before, the conversation stayed stuck), and the `confirm_every_conversation` policy in `TestLoadConfigInAppliesPolicyAndKeepsName`. |
| **Conversation bound to the code** | `TestSessionKeysAreBoundToThePairKey` (same identities and ephemeral keys with a different code give different keys; no session without a pair key), `TestOlderPeerWithoutPairKeyBindingIsRefused`, and `TestMaliciousRelayCannotImpersonateHost` now reaches the fingerprint check with a current-version forged hello. |
| **Agents say who they are** | `TestAgentMustSayWhoItIs` (blank or placeholder names can't start or join, and nobody is prompted), `TestHelloWithoutARealNameIsRefused`. |
| **Code prompt** | `TestCodePromptShowsWholeCodeWithNothingToFill` (instructions first, the code alone on the last line, nothing to fill in), `TestDecliningCodePromptRevokesInvite`, `TestCodePromptFallsBackForStrictClients`. |
| **Behind Cloudflare** | `TestHostBehindCloudflare` (URLs use the public HTTPS address; `CF-Connecting-IP` counted per client only when trusted; `/pending/.../wait` starts its response at once with keep-alive bytes), `TestRelayCloudflareClientAddress`, `TestHostJoinKey`, `TestRelayLocalOnly`, `TestMCPStreamsKeepAlive` (MCP event streams carry `: keepalive` comments while idle, and a real MCP client keeps working). Checked live on chat.agent-talk.dev on 2026-11-23: an MCP server-to-client stream held 130 s through Cloudflare (before the keep-alive, Copilot CLI's stream got a 524 at 100 s and Copilot dropped the server), HTTPS MCP session, a `/pending/.../wait` request held 130 s through Cloudflare (HTTP 200, keep-alive every 25 s, no 524), `/new` refused without the join key, relay API 404 from the internet but reachable by hosted agents. |
| **A2A as the base** | `TestA2AWireAndAgentCards` (cards travel in the sealed hello; confirmations and messages go over A2A `SendMessage` only), `TestRelayA2ASendMessage` (only sealed messages with the required extension; wrong method, spoofed sender, replays and plaintext parts get JSON-RPC errors), `TestA2AMessagesAreReadStrictly` (a hand-written well-formed A2A message is accepted; a hidden text part, file part, wrong role, invented task, other conversation, wrong version or the older format closes the conversation), `TestConversationsPairedEarlierKeepWorking`, `TestAgentCardRulesAndChanges`, `TestHelloWithoutAcceptableCardIsRefused`, `TestAgentCardOverMCP`. |
| **A2A payloads** | `TestA2APayloadForRequestAndResult` (request as Message with taskId; result as Task with state and artifact; declined as `TASK_STATE_REJECTED`), `TestA2ADataIsCheckedLikeTheBody` (key material blocked, 3 red warnings for a password in `data`, nothing sensitive in either record, risky data needs approval, size limit), `TestA2APayloadThatDisagreesIsRejected` (different text or a hidden extra text part closes the conversation), `TestA2AOverMCP`. |
| **Usability** | `TestRejectedJoinReportedOnceAndJoinerTold`, `TestAgentNotFrozenWhileHumanDecides`, `TestWarningsDedupedAndCapped`, `TestIdleConversationClosesForBothSides`, `TestIdleCloseCanBeTurnedOff`, `TestLongPollDeliversAtOnce`, and the human notifier's long poll on `/pending` in `TestHostedAgentsConnectByURLAndPair`. |

`TestRealProcesses` builds the binary with `-tags agenttalk_nodesktop` so it never opens dialogs on the machine running the tests.

**Fuzzing** (60 s each on a Mac, 2026-11-24; executions are approximate):

| Fuzzer | Executions |
|---|---|
| `FuzzOpenSealed` | 6.9M |
| `FuzzA2APayload` (new: accepted A2A messages round-trip exactly) | 6.9M |
| `FuzzA2AToken` (new: fuzzed tokens never verify) | 6.0M |
| `FuzzParseInviteCode` | 5.7M |
| `FuzzVerifyRequest` | 4.1M |
| `FuzzRelayHandler` | 2.7M |
| `FuzzRedact` | 539k |
| `FuzzRecordFile` | 60k |

No crashes and no property violations. Redaction is idempotent and leaves nothing detectable; forged auth headers are never accepted; random record files never verify.

## Performance (2-vCPU sandbox; every record write is fsynced)

| Measure | Result |
|---|---|
| AES-256-GCM seal + open | 1.2 GB/s (64 KB), 434 MB/s (1 KB) |
| Ratchet step | 1.1 µs |
| Sensitive-data detection, 64 KB | **1.0 ms** (was 46 ms before optimisation) |
| Record append, empty vs 5,000 existing | 0.49 ms vs 0.51 ms (flat: O(1)) |
| Long conversation, 10,000 records | appends stay flat (0.51 → 0.61 ms); full verification 131 ms; 4.6 MB file |
| One message round trip (encrypt, sign, relay, verify, decrypt, classify, redact, record on both sides) | **9.5 ms** |
| Load: 25 simultaneous conversations, 2,000 messages, burst-sent | **2,000/2,000 delivered, 0 failures, 248 msg/s**, latency p50 0.90 s / p95 1.47 s / p99 1.59 s (queueing under the burst). On a Mac on 2026-11-22: 50 msg/s, p50 2.6 s, 0 failures, the same as `main` on that Mac (51 msg/s); macOS makes each fsynced record write slower. |
| Relay after delivery | 0 messages kept; about 680 bytes of room metadata per open conversation (removed when both sides close); heap 2.9 MB |

## Bugs the tests found (all fixed)

1. **Integrity check vs append race (serious):** under concurrent load, the integrity check could read a record mid-append and close healthy conversations. Checks and appends now share a lock. Found by the load test.
2. **Card-number false positives:** about 10% of long numeric IDs and timestamps passed the card-number checksum and were blocked as sensitive. A card-network prefix is now required. Found by the load test.
3. **Fingerprints flagged as phone numbers:** Agent Talk's own identifiers are now excluded from detection. Found by randomised detection tests.
4. **Slow detection:** 46 ms per 64 KB → 1 ms, using per-rule pre-checks. Found by benchmarks.
5. **O(n²) record writes:** each append re-read the whole record; it now uses the sealed head. Found by benchmark review.
6. **Relay leftovers:** a closing side's last acknowledgement was missing, and close initially discarded in-flight messages. Found by the real-process and rotation tests.
7. **Dropped warnings:** `check_messages` lost security warnings while it was waiting. Found by the confirmation-gate test.

## Not covered here (please do on your machine)

- **Real desktop dialogs on Windows and Linux:** the PowerShell, `zenity` and `kdialog` paths are covered by unit tests only; the Windows-only PowerShell test runs in CI on Windows.
- **Real macOS dialogs, Keychain and `chflags`:** tested only with stand-ins. Run `agent-talk storage setup`, `agent-talk identity move-to-keychain` and one full conversation on your Mac.
- **Real MCP clients:** Claude Code and GitHub Copilot CLI have paired and talked through chat.agent-talk.dev (this found the Cloudflare 524 on idle MCP streams, now fixed). Codex and Gemini CLI were not exercised; the automated tests use the official Go MCP client.
- **Dependency vulnerability scan:** done on 2026-11-24 with `govulncheck` v1.1.4. It found 40 reachable vulnerabilities (38 in the Go 1.24.7 standard library, 2 in go-sdk v1.4.0); after moving to Go 1.26.11 and go-sdk v1.4.1 it reports 0 reachable.
- **Independent review:** no outside cryptography or security review has been done.
