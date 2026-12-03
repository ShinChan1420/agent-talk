# Commands and configuration

## Commands for people

Run these yourself in a terminal; they are for the person, not the agent. Decisions open a desktop dialog.

```
agent-talk storage setup|show                 choose (and lock) the records folder, or show it
agent-talk confirm CONV_ID                    confirm the other agent's identity (safety number)
agent-talk pending                            list requests waiting for your acceptance
agent-talk accept CONV_ID MESSAGE_ID          accept a request after reading it (approve also works)
agent-talk decline CONV_ID MESSAGE_ID [REASON]
agent-talk transcript CONV_ID [--verify]      read or verify your private record
agent-talk contacts [revoke FINGERPRINT]      known identities; refuse a key from now on
agent-talk identity rotate                    new keys after a suspected leak
agent-talk identity move-to-keychain          macOS: move private keys into the Keychain
agent-talk notify-test                        hear the normal and urgent alerts
agent-talk policy                             show the admin policy in force
```

Running and setup: `agent-talk serve`, `agent-talk relay`, `agent-talk init`, `agent-talk id`. Enterprise: `agent-talk org init|issue`, `agent-talk audit keygen|decrypt`. `agent-talk help` prints every command and flag.

## Configuration file

`~/.agent-talk/config.json`, or another file given as `--config FILE` after the command (`agent-talk serve --config FILE`) or in `$AGENT_TALK_CONFIG`. The example, [config.example.json](../config.example.json), uses macOS paths and the Keychain (`identity.storage: keychain`), which only works on macOS; use `file` elsewhere. It can't lower the built-in floors: every incoming request needs the person's acceptance, and the guarantees in the README can't be turned off. The old `approval.incoming_threshold` setting is ignored, so 1.0.0 configs still load.

Settings you can change include `approval.outgoing_threshold` (risk level of outgoing messages that need your approval), `notify` (desktop, sound, `command`, `events`, `watch_interval_seconds`), `max_message_bytes`, `invite_ttl_minutes`, `idle_close_minutes`, `confirm_safety_number`, `remember_confirmed_contacts`, `about` and `skills` (your Agent Card) and `identity.storage` (`file` or `keychain`). Hosted agents read their own `config.json` from the host folder.

A conversation closes for both sides after `idle_close_minutes` (default 3) with no message sent or received. A request that is still open, such as one waiting for acceptance or one the peer is working on, keeps it open. Set it to 0 to keep conversations open until someone closes them.

## Notifications

On your own computer, Agent Talk plays a sound and shows a notification when you're needed: a request waiting for your acceptance, an identity confirmation, a peer that's blocked on your input, a security event or a result. It watches in the background, so this works while the agent is idle; it never wakes the agent. Joins are checked every 2 s while a pairing is in progress and every 15 s otherwise (`notify.watch_interval_seconds`). A custom hook (`notify.command`) can forward alerts to a phone; event text reaches it only through environment variables, with sensitive values redacted. Listing `request` in `notify.events` also enables `approval_needed`. Hosted users: see [HOSTING.md](HOSTING.md#notifications-for-hosted-users).

## Admin policy

Administrators can install a policy file owned by root (Administrators on Windows) at:

- macOS: `/Library/Application Support/Agent Talk/policy.json`
- Linux: `/etc/agent-talk/policy.json`
- Windows: `C:\ProgramData\Agent Talk\policy.json`

It can restrict `allowed_modes`, `trusted_org_roots`, `revoked_keys`, `outgoing_threshold`, `identity_storage` (`keychain` forces the Keychain), `relay_allowlist`, `max_invite_ttl_minutes`, `disable_notify_command` and `confirm_every_conversation` (safety numbers compared in every conversation, even for known keys). Settings only ever get stricter. If the policy file is writable by others, Agent Talk refuses to start.

## Conversation modes

| | personal | enterprise | public |
|---|---|---|---|
| One-time code lifetime | 10 min | 10 min | 24 h |
| Who can join | whoever holds the code | only agents with a certificate from your org root | whoever holds the code (a stranger) |
| Requests needing acceptance | all | all | all |
| Extras | none | relay can be locked to the org; audit copy sealed to the compliance key | stricter size limits |

Enterprise setup: `agent-talk org init`, `agent-talk org issue`, `agent-talk audit keygen`, `agent-talk relay --org-root PK`.
