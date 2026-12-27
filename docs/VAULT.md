# Vault file and pairing code, version 2

The vault is a second copy of the key seeds. Keygate is locked until one Windows Hello touch unlocks the vault, for 1, 4, 8
or 20 hours. While it is unlocked, requests can be approved at the PC and by a paired phone. There is one file, `vault.bin`,
next to the key files, with or without a phone. The key files are not changed. The rules for what may be approved when are in
`formal/SPEC.md`.
Code: `crates/keygate-win/src/vault.rs` and `crates/keygate-core/src/pairing.rs`, which the app uses too. Tests:
`crates/keygate-win/tests/vault.rs`, `tests/phone.rs` and `crates/keygate-core/tests/pairing.rs`.

## File

Integers are big-endian. In this order, nothing before or after:

| Bytes | Field |
|---|---|
| 13 | `"keygate-vault"` |
| 1 | Version, `2` |
| 32 | Challenge, random, made with the first vault; Hello signs it |
| 12 | AES-GCM nonce, random, new at every write |
| 1 | `1` if a phone is paired, else `0`; no other value |
| 16 | Only with a phone, as the next three fields: pairing id, random, made at pairing |
| 65 | The phone's approval key, an uncompressed P-256 point |
| 65 | The phone's connection key, the same |
| 4 + `n` | Length `n`, then the phone's name in UTF-8 |
| 4 | Number of keys `k` |
| 64 × `k` | For each key: its Ed25519 public key (32), then SHA-256 of the exact key file the seed was taken from (32) |
| 32 × `k` + 16 | The `k` seeds in the same order, encrypted, and the GCM tag |

Everything before the encrypted seeds is GCM associated data. Nothing in the file is believed until it has decrypted, and each
seed must give the public key listed for it. A file over 64 KiB, with the same key twice, or with a phone key that is not a
P-256 point, is refused.

Version 1 is the same without the phone's presence byte: a phone is always there. It is still read, and written as version 2
at the next unlock.

## Encryption

- Hello signs `"keygate-vault-challenge-v1" || 0x00 || challenge`. The signature is the same every time (RSA PKCS#1 v1.5), as
  for a key file, and the prefix differs from a key file's, so one never opens the other.
- AES-256-GCM key: HKDF-SHA256 with salt `challenge`, the signature as input and info `"keygate-vault-key-v1"`.
- A write goes to a temporary file that then replaces the old one, as for a key file.

## Unlock and Refresh

1. Read the file. Its key list says only which keys to ask for.
2. For each key file that is new or has another hash, one Hello touch. A cancelled touch leaves that key out.
3. The vault's touch, last. It opens the old copy. The phone in the authenticated bytes must be the one keygate has been
   serving, or nothing is opened.
4. A new copy is written if the keys or the version changed, and only then is the vault reported unlocked, so that the time
   counts from here.

With no file, the first Unlock takes a touch for each key and then the vault's, which may create the Windows Hello
credential. No new file is made while keygate knows a phone: the phone came from a file that is gone, and nothing has shown
that the user paired it. Removing the phone first is the way on.

A damaged or changed file is refused. With a phone, removing it deletes the file; without one, delete the file by hand. An
empty file counts as no file.

"Refresh" is the same steps on an unlocked vault. It starts the time anew and ends nothing that was allowed.

The phone is offered a key only while its present key file has the listed hash; this is checked again at each approval. A key
that was added, changed or restored is not offered to the phone until the next Unlock or Refresh; the PC can use it at once. A
key that was changed or removed stays in the old copy, encrypted, until the next write.

The vault locks when the time is up, on "Lock now" and when keygate quits, not when the screen locks. Locking ends every
time that was allowed and drops the private keys from memory. It is locked at every start.

The phone known at start comes from this file before it is authenticated. That is safe only because nothing can be approved
until the vault is unlocked.

## The time

The time picked last is kept in `unlock-hours.txt` as `1`, `4`, `8` or `20`, and offered next. Anything else in the file
counts as `20`. It is not protected: the button and the tray item always name the time they will use.

## Pairing and removing the phone

Pairing needs the unlocked vault and one Hello touch, which writes the phone into the file.

Removing takes one Hello touch and works also on a locked vault, which stays locked. The main window offers it on the
Phone page, and on the Locked page only after an unlock has reported a problem. The file is written again without the
phone. If that cannot be done it is deleted; if it cannot be deleted it is emptied, and if that fails too the pairing id goes
into `removed-phones.txt`, one hex id per line; a vault with a listed id is not loaded.

A copy of the file from before the removal, put back by another program, brings that phone back at the next start and unlock.
Windows Hello signs the same challenge as before, so keygate cannot tell the old file from a new one.

## Pairing code

Both screens show it. SHA-256 over `"keygate-pairing-code-v1" || 0x00` and then, each as a 4-byte length and the bytes: the
QR code's one-time secret, the PC certificate's fingerprint, the address as text, the phone's approval key, its connection
key and its name in UTF-8, all as they were sent. The first 60 bits, five at a time from the top, index
`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`. Shown as `XXXX-XXXX-XXXX`.

Example: secret 32 bytes of `01`, fingerprint 32 bytes of `09`, address `100.64.0.1:4000`, approval key `04` and 64 bytes of
`02`, connection key `04` and 64 bytes of `03`, name `Pixel`: `K9DT-DQLW-R7ED`.

The app uses the same function. How the fields travel: `BRIDGE.md`.
