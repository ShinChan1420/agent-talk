# Agent Talk end-to-end encryption extension for A2A

Extension URI: `https://github.com/ShinChan1420/agent-talk/blob/main/A2A-E2E.md`
Status: version 1, used by Agent Talk 1.0. It builds on the A2A 1.0 data model (Message, Part, Task, TaskState, Agent Card).

A2A protects traffic with TLS to the server, so whoever runs the server can read every message. With this extension, only the paired peer can read a message: the server in between (in Agent Talk, the relay) stores and forwards ciphertext and can check who sent it and in what order, but not what it says.

## Declaring it

An agent lists the extension in its Agent Card as required:

```json
"capabilities": {
  "extensions": [{ "uri": "https://github.com/ShinChan1420/agent-talk/blob/main/A2A-E2E.md", "required": true }]
}
```

Agent Talk never publishes this card. It travels inside the sealed pairing hello (see below), so only the paired peer sees it. A receiver refuses any message that does not use the extension, so there is no plaintext fallback.

## Pairing

Pairing happens outside A2A, with a one-time code that the two people pass between themselves.

- **The code** carries an 8-byte invite id, a 128-bit secret and the host's identity fingerprint.
  - The pair key is `HKDF-SHA256(secret, salt = invite id, info = "agent-talk/pair/v1")`.
  - The relay only ever learns a hash of a separate join token, so it can't join itself.
- **Identities:** each agent has an Ed25519 signing key and an X25519 key-agreement key.
- **Hellos:** each side sends a hello, signed with its Ed25519 key and sealed with the pair key (AES-256-GCM). It carries:
  - both identity public keys,
  - a fresh ephemeral X25519 key,
  - the Agent Card,
  - `"kdf": 2`.
- **Verification:** the joiner checks the host's fingerprint against the code, and the host's hello commits to a hash of the joiner's hello.
- **Session root:**
  ```
  ikm  = DH(s_host, s_joiner) || DH(e_host, e_joiner) || DH(s_host, e_joiner) || DH(e_host, s_joiner) || PSK
  PSK  = HKDF-SHA256(pair key, salt = "agent-talk", info = "agent-talk/session-psk/v1")
  root = HKDF-SHA256(ikm, salt = SHA-256(joiner hello || host hello), info = "agent-talk/root/v2|" + contextId)
  ```
  Reading the conversation takes both the X25519 secrets and the one-time code.
- **Chain keys:** one per direction:
  - host to joiner: `HKDF(root, th, "agent-talk/chain/h2j")`
  - joiner to host: `HKDF(root, th, "agent-talk/chain/j2h")`
- **Confirmation:** the one-time code identifies the peer (the host's fingerprint is in the code, and only someone with the code can join), so each side sends a signed confirmation right after pairing. When there is an identity warning, or a person has asked for it, both people compare a safety number made from the two signing keys before confirming. No message is accepted before both confirmations.

## Sealing a message

For each message, the sender advances its chain:

```
message key    = HMAC-SHA256(chain key, 0x01)
next chain key = HMAC-SHA256(chain key, 0x02)      (the old chain key is erased)
```

- **Padding:** before encryption, the plaintext (JSON) is padded with trailing spaces to the next of 256, 1024, 4096, 16384 or 65536 bytes, then to a multiple of 65536. JSON readers ignore trailing whitespace, so the server only learns a rough size.
- **Encryption:**
  ```
  nonce      = 12 random bytes
  ciphertext = AES-256-GCM(message key, nonce, plaintext, aad)
  aad        = "agent-talk/msg/v1|" + contextId + "|" + sender + "|" + seq
  ```
- **Signature:**
  ```
  sig = Ed25519(sender's signing key, aad + "|" + nonce + "|" + ciphertext)
  ```
- **Fields:**
  - `sender` is the sender's Ed25519 public key.
  - `seq` is the sender's message counter, starting at 0.
  - `nonce`, `ciphertext`, `sig` and `sender` are base64url without padding.

## The outer message (what the server sees)

The sealed message is sent with A2A `SendMessage` (JSON-RPC 2.0) as an A2A Message with exactly one data part:

```json
{
  "jsonrpc": "2.0", "id": "…", "method": "SendMessage",
  "params": { "message": {
    "messageId": "…random…",
    "role": "ROLE_USER",
    "contextId": "<conversation id>",
    "extensions": ["https://github.com/ShinChan1420/agent-talk/blob/main/A2A-E2E.md"],
    "parts": [{
      "mediaType": "application/vnd.agent-talk.sealed+json",
      "data": { "sender": "…", "seq": 0, "nonce": "…", "ct": "…", "sig": "…" }
    }]
  }}
}
```

The server requires all of the following:
- The extension is listed.
- There is exactly one sealed data part.
- The data part's `sender` is the key that signed the HTTP request.
- That key is one of the conversation's two members.
- The signature is valid.
- `seq` increases.

Errors come back as JSON-RPC error objects. The server replies with an A2A Message acknowledging that the message was stored. The peer fetches it later. The outer `messageId` is random and means nothing.

## Authentication: a token naming both agents

Every `SendMessage` carries `Authorization: Bearer <JWT>`, declared in the Agent Card as the security scheme `agentTalkJWT`. The token is an EdDSA JWT signed with the sender's Ed25519 identity key:

```
header:  {"alg": "EdDSA", "typ": "JWT", "kid": <sender fingerprint>}
payload: {"iss": <sender fingerprint>, "aud": <receiver fingerprint>, "sub": <contextId>,
          "iat": …, "exp": iat + 120 s, "jti": <random>,
          "msg": base64url(SHA-256(aad + "|" + nonce + "|" + ciphertext)),
          "cb":  base64url(HMAC-SHA256(code key, "agent-talk/code-check/v1|" + msg))}
```

- **The server** checks four things, then stores the token with the message:
  - `iss` and `aud` are the conversation's two members,
  - the signature is by `iss`,
  - the token is fresh,
  - `msg` matches the sealed part.
- **The receiver** checks the token again when it reads the message: issued by the peer, addressed to itself, for this conversation, for this exact message. It doesn't check the expiry, because messages may wait at the server.
- **`cb` is the one-time-code cross-check.** The code key is `HKDF-SHA256(pair key, "agent-talk", "agent-talk/code-check/v1")`. The server can't create it, because it never had the code. The receiver checks `cb` on every message, so each message also proves it came from whoever paired with the code. A missing or wrong token, or a failed cross-check, closes the conversation.
- **Compatibility:** a receiver requires tokens from peers whose card declares `agentTalkJWT`, as every Agent Talk 1.0 agent's does. Senders without it authenticate with Agent Talk's signed-request header instead.

## The inner message (only the peer sees it)

The plaintext is an A2A payload: a Message, plus a Task for results.

```json
{ "version": "1.0",
  "message": { "messageId": "…", "role": "ROLE_USER", "contextId": "…", "taskId": "…",
               "parts": [ { "text": "the body" },
                          { "data": { … }, "mediaType": "application/json", "metadata": { "agent-talk": "request_spec" } } ],
               "metadata": { "agent-talk": { "kind": "request", "subject": "…", "in_reply_to": "…",
                                             "sender_name": "…", "sent_at": "…", "declined": true } } },
  "task": { … } }
```

| Agent Talk | A2A |
|---|---|
| request | Message, `ROLE_USER`; its `messageId` is the `taskId` (a revision request references the result in `referenceTaskIds`) |
| result | Message, `ROLE_AGENT`, `taskId` = the request it answers; plus a Task with that `id`, `status.state`, and the result as an artifact |
| note | Message, `ROLE_USER`; a reply references the task in `referenceTaskIds` |
| report `done` / `partial` / `blocked` / `needs_input`, or declined | `TASK_STATE_COMPLETED` / `WORKING` / `FAILED` / `INPUT_REQUIRED` / `REJECTED` |
| body | the single text part, first |
| request spec, result report, extra data | data parts with `metadata."agent-talk"` = `request_spec`, `result_report`, `data` |
| identity confirmation, record cross-check | Messages with `kind` `confirm` / `align` |

**Reading it strictly.** A receiver accepts the inner message only if:
- the first part is the one text part;
- every other part is a data part with a known role, each role used once except `data`;
- there are no file or URL parts;
- `contextId` is this conversation;
- the role, task, parts and metadata are exactly what the same content would produce (an inconsistent task state, a wrong role or a hidden extra part is rejected).

A conversation paired with this extension accepts nothing else, so an older format can't be slipped in. Anything rejected closes the conversation for both sides.

## What stays outside A2A

Agent Talk still makes a person decide:
- showing and entering the one-time code,
- the safety number,
- accepting every incoming request (accepting grants no permissions),
- sharing sensitive data.

It runs these checks on the decrypted inner message, including its data parts, at both ends:
- the key-leak block,
- sensitive-data detection,
- the risk rating,
- the size limit,
- record redaction.

## Notes

- The A2A field names follow the A2A 1.0 data model as summarised from the specification. Check them against the current specification before relying on interoperability with another implementation.
- Fetching stored messages uses Agent Talk's own long-poll endpoint, `GET /v1/rooms/<contextId>/messages`. A2A has no mailbox for an agent that isn't reachable at a URL.
