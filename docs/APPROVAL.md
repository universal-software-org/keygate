# Phone approval, version 2

The paired phone approves one waiting request by signing it, with a fingerprint, together with what the user chose.
Code: `crates/keygate-core/src/approval.rs`, used by keygate and the app. Test vectors: `crates/keygate-core/tests/approval.rs`.

## Signature

ECDSA P-256 with SHA-256 by the phone's approval key, DER encoded, over the signed bytes below. Either half of `s` is
accepted: Android's keystore does not normalise it, and a second signature for the same bytes approves nothing new.

keygate keeps the public key as an uncompressed SEC1 point: `04`, x and y, 65 bytes (the end of Android's X.509 encoding).

## Signed bytes

Integers are big-endian. In this order, nothing before or after:

| Bytes | Field |
|---|---|
| 26 | `"keygate-phone-approval-v2" \|\| 0x00`: the domain separation, which carries the version |
| 16 | Pairing id, random, made at pairing |
| 32 | Request nonce, random, made by keygate for this request |
| 32 | SHA-256 of the exact login data that the SSH key is to sign |
| 4 + `n` | Length `n`, then the SSH public key as on the wire |
| 1 | Server: `0` unknown, `1` known |
| 4 + `m` | Only if known: length `m`, then the server's host key as on the wire |
| 1 | Session: `0` no valid proof, `1` present |
| 32 | Only if present: the session's Ed25519 public key |
| 1 | Shared: `1` if a window for this key covers every session on the PC, else `0` |
| 4 | Choice in seconds: `0` for Once, else the window time (900, 3600, 14400, 28800 or 72000) |

Every field has a fixed length, says its own, or is announced by a flag, so two different requests or choices never give the
same bytes. A new format gets a new prefix.

Version 1 had the prefix `"keygate-phone-approval-v1" || 0x00` and no shared byte. keygate still accepts it from an older
app, but only for a key that is not shared: such an app could not have shown that a window would cover every session.

## What keygate accepts

keygate builds the signed bytes from its own row and the choice the message claims, and checks the signature against them.
The result counts only if, at that moment:

- the row still waits on the phone (100 seconds at most; it is gone once signed, so an approval works once);
- the key that signed and the pairing id are those of the paired phone;
- the vault is unlocked and offers the SSH key;
- for a window time: the request has a valid session and the server the key is pinned to, and the screen is not locked if the
  key ends its windows at screen lock;
- the shared byte is the key's own setting.

Otherwise nothing is signed and the row keeps waiting. A choice that is not allowed is never turned into another one.

## What the phone must check itself

The bytes hold only the hash of the login data. The app is given the data, checks that it is an SSH login with the named key
and server, and builds the signed bytes itself from what it shows.
