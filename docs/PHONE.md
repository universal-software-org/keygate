# Approving from the phone (design)

**Status: design and rules approved by the user on 2026-12-26; being built, see the build order.** The rules are locked in `formal/SPEC.md`.

Without a phone, a locked PC refuses every new request and every approval needs Windows Hello at the PC. A paired phone can
also approve, with the PC's screen locked or not.

## Decisions (user, 2026-12-26)

| Topic | Decision |
|---|---|
| Keys | One set: the five keys on the PC. No server changes. The phone approves, the PC signs |
| Unlocking | One Hello touch unlocks the vault (all keys) for 1, 4, 8 or 20 hours. Locked, nothing signs, with or without a phone |
| Where a request goes | To the PC and the phone at the same time. The first answer counts, also Deny |
| What the phone can choose | The same as the PC: Once, the key's default time, or another time up to 20 hours |
| Delivery | A push that only says something is waiting (Google FCM, in a Firebase project of the user; Google sees when, not what); the request itself goes over Tailscale |
| Lock now | Also ends every open window |
| Phones | Android first (Pixel). Nothing in the design may depend on Android |
| App id | `org.universalsoftware.keygate`, from the Pixel test on, so the Firebase project is set up once |

## How it works

1. In the morning: click Unlock in keygate and touch the reader once.
2. An agent runs `git push`.
3. keygate shows the request on the PC and sends a push. Tapping the phone's notification fetches the request over Tailscale.
4. The phone checks the request itself and shows the server, the session, the command as reported by the PC, and the choices.
5. A fingerprint signs the choice. keygate checks that signature and signs the login.

Whoever answers first decides, and the request then goes away on the other side. No answer in 100 seconds refuses it.

**Unlocked is not approved.** The vault only has to be unlocked. At the PC every approval still takes Hello: if a click
were enough, an agent running as the user could click.

## The vault

One file beside the key files holds a second copy of the key seeds, encrypted under the Hello signature of its own
challenge (`VAULT.md`). The key files and approval at the PC stay as they are. It exists without a phone too.

- It locks when the time is up, on "Lock now" and when keygate quits, not when the screen locks. Locking ends every window.
- "Refresh" is one more touch, which starts the time picked anew and ends no window.
- A key that was added, changed or restored while the vault is unlocked is synced into the unlocked vault (and warm unlock, if armed) immediately with no extra Hello touch; removing a key drops it immediately. Keys added via CLI while locked are pulled in at the next Unlock.

## The phone

- **Approval key:** P-256 in secure hardware, one fingerprint per signature. It is not an SSH key and works on no server.
- **Connection key:** a second key, without fingerprint, only to fetch requests.
- **What an approval signs:** format version, pairing, a random number keygate made for this request, the hash of the exact login data,
  the key, the server, the session's public key, and the choice (Once or which time). It works for one request, once.
- **What the phone checks itself:** that the data is an SSH login with one of the known keys, not forwarded, and that the server proved its host key
  (`session-bind`). The server's name comes from the paired PC's current list fetched over pinned TLS. A server not on that list is shown as unknown, Once only.
- **What it can't check:** the session's name and the command. They are labelled "reported by the PC", as in keygate's window today.
- A new fingerprint enrolled on the phone makes the approval key unusable, so the phone has to be paired again.

## Pairing

1. "Pair a phone" in keygate shows a QR code: address, certificate fingerprint and a one-time secret, valid for two minutes.
2. The app scans it and sends its two public keys.
3. Both screens show the same 12-character code, made from everything exchanged. It is long enough that another program can't make a key to match it.
4. The user compares them, clicks Confirm in keygate and passes Hello, which writes the phone into the vault file.

Pairing needs the unlocked vault and takes one touch.

Removing a phone takes one touch, also on a locked vault, which stays locked. It refuses what waits on the phone only and
ends every open window. Several phones are possible later; the rules are checked with one.

## Parts

| Part | Job | Trusted with |
|---|---|---|
| `keygate.exe` | Vault, rules, checking approvals, signing. Still no network code | Everything |
| `keygate-bridge.exe` (new) | Talks to the phone and sends the push. A child of keygate, over its stdin and stdout | Delivery only. It can lose or delay requests, not approve them |
| `keygate-core` | Parser and rules, plus the approval format. Also used in the app | – |
| Android app | Small native app: screens, keys, fingerprint, push | Its own two keys |

- The bridge always binds `127.0.0.1:7390` (coexisting with `tailscale serve --tcp`) and, on Windows, directly binds eligible Private-profile LAN and VPN IPv4 interfaces per the user's chosen `bridge-mode.txt` (`auto`, `vpn`, or `custom`), never exposing Public or Domain networks. TLS uses the pinned certificate from the QR code.
- The credential for sending pushes is on the PC, where an agent could read it. It allows pushes to the app, and so false alarms, nothing else.
- The app shows a request only after fetching and checking it.

**Kept open for iOS:** P-256, the shared Rust checks, a versioned message format, no lasting connection, and a push sender that can be replaced.
Later cost: an iPhone app, Apple's yearly fee, and a Mac or cloud Mac to build.

## Where a request goes

| | Vault unlocked | Vault locked |
|---|---|---|
| Screen unlocked | PC and phone | Waits on the PC for the unlock; the phone says "Unlock Keygate on the PC" |
| Screen locked | Phone | Refused at once; the phone is told why |

- An open window for the same session, key and server is used first.
- Unlocking the screen brings what waits on the phone to the PC's window too.
- A key that the vault does not offer is asked on the PC only, and refused if the screen is locked.
- A key set to end its windows at screen lock gets Once only on the phone while the PC is locked.
- Without a phone a request waits on the PC; with a locked screen it is refused.

## Rules

`formal/SPEC.md`, locked. For the phone: 1, 2, 7, 8, 9 and 10 were extended, and 11 (`vaultBacked`), 12 (`vaultBounded`), 13
(`pairedOnly`) and 14 (`rowsVisible`) are new.

## What it does not stop

- Everything listed under "Threat Model & Non-Goals" in `README.md`, including a false command line in the prompt. A time window approved on the phone rests on the session name
  the PC reports, as it does at the PC.
- A program that can read keygate's memory while the vault is unlocked gets all keys, not only the one in use. Other programs of the user are blocked from this;
  an administrator is not.
- An agent that draws a false keygate window while you pair. Pair with no agents running.
- An old copy of the vault file being put back, with a phone you removed since. It helps only someone who has that phone and your fingerprint.
- The PC being asleep, or restarted and not signed in: nothing can be approved.

## Build order

1. **Pixel test: done on 2026-12-26, except delivery.** The approval key is in StrongBox, refuses to sign without a fingerprint and gives one signature
   per fingerprint. `keygate-core` runs in the app and gave the right answer for a good, a changed and a forwarded login. Once and 1 hour were approved from the locked
   phone, with the request on the phone 0.5 to 2.4 s after sending (Wi-Fi, phone recently used).
   **Still untested:** delivery on mobile data and from deep sleep. The overnight run was cancelled (user); step 6 checks it.
2. **Rules: done on 2026-12-26.** Model and `SPEC.md` checked (28.6 million states, 47 deliberate bugs caught), reviewed and locked.
3. **Core: done on 2026-12-26.** Phone rows, vault state and the approval format (`docs/APPROVAL.md`).
4. **Windows: done on 2026-12-26**, with a stand-in for Hello: vault file (`docs/VAULT.md`), Unlock, Lock now, pairing. Real Hello, a real
   lock and the notifications are still untested; step 6 checks them.
5. **Bridge: done on 2026-12-26** (`docs/BRIDGE.md`), tested with a test phone on 127.0.0.1 and a stand-in for Google. Real Tailscale forwarding and
   real FCM are untested.
   **App: done on 2026-12-26** (`docs/APP.md`), tested on an emulator against the real broker and bridge with a stand-in for
   Hello. StrongBox, real FCM delivery, a real camera and Tailscale are untested on it; step 6 checks them.
6. **End to end** on the test pipe with the emulator, then the Pixel: screen locked, vault locked, answered at the PC, expired, denied, a changed choice, a replayed approval, an unpaired phone. On the Pixel also
   delivery on mobile data after at least an hour asleep, several times, well under 100 seconds. If that fails, rethink the delivery.
   **One vault for the PC and the phone (user, 2026-12-26):** the rules, the programs and the app were changed to what is
   above. Away is gone.
7. **Independent review** of the finished change, then new exe hashes, the Defender exclusion for the bridge if needed (ask first), and install.
