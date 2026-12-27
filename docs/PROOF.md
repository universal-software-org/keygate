# Session proof, version 1

`keygate-ssh` passes one to `ssh.exe` for each command, as `-o Tag=<proof>`. Code: `crates/keygate-core/src/proof.rs`.

## Text form

    kg1.<payload>.<signature>

Both parts are base64url without padding (RFC 4648 section 5), so the text is only `A-Z a-z 0-9 - _ .`: no spaces, quotes,
`#`, `=` or backslashes. At most 320 characters (a 64-byte name gives about 260).

## Payload

| Bytes | Field |
|---|---|
| 32 | Session public key (Ed25519). This is the session's identity |
| 16 | Nonce, random for each proof |
| 8 | Issue time, Unix seconds, big-endian |
| 1 | Name length `n`, 0 to 64 |
| `n` | Display name, UTF-8 |

Nothing may follow the name.

## Signature

Ed25519 by the session key over `"keygate-session-proof-v1" || 0x00 || payload`, checked with `verify_strict`.
The prefix is the domain separation and carries the version; a new format gets a new prefix in both places.

## Validity (wall clock)

Accepted while `issued - 5 <= now <= issued + 30 + 5`: 30 seconds, with 5 seconds of clock skew either way.

## Single use

The approval machine remembers (session key, nonce) until the proof can no longer be accepted, then forgets it. So that a wall
clock set back cannot revive a forgotten proof, it also refuses any proof that expires no later than one it has forgotten.
The store holds 4096 entries; when it is full, further proofs count as no proof (Once only). The store is in memory: after a
restart of keygate, a proof less than 35 seconds old could count once more (it can lead only to a prompt, as windows are gone).

## Display name

Text for the prompt only, never used to identify anything. Control characters, bidirectional controls and invisible
characters are removed (`display_name`). It can be empty after that. Look-alike letters are not handled.

## What a proof does not bind

It names no server, key or command: whoever sees a proof before its first use can spend it on a request of their own, which
gets that session's windows. See "Threat Model & Non-Goals" in `README.md`.
