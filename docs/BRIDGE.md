# Phone delivery, version 1

`keygate-bridge.exe` carries requests to the paired phone and answers back. It is **trusted with delivery only**: keygate
checks every approval (`APPROVAL.md`) and every pairing itself. This document is enough to write the app's side.

Code: `crates/keygate-bridge` (the bridge), `crates/keygate-wire` (both formats and the QR text), `crates/keygate-win/src/bridge.rs`
(keygate's end). A phone written from this document, for tests: `crates/keygate-bridge/tests/common/phone.rs`.

## Reaching the PC

The bridge always binds `127.0.0.1:7390` (for `tailscale serve` and local tests) and, on Windows, automatically binds each eligible **Private-profile** LAN or VPN IPv4 interface directly (never `0.0.0.0`, and never Public or Domain networks):

- **Automatic Private LAN / VPN (default when `endpoints.txt` is absent):**
  - Discovers active Private Wi-Fi/Ethernet adapters and Private VPN tunnels (Tailscale, WireGuard/Wintun, ZeroTier, OpenVPN) via `GetAdaptersAddresses`, `GetIfEntry2`, and `INetworkListManager`, excluding loopback, APIPA, Bluetooth PAN, and host-only/WSL/Hyper-V/Docker/VMware/VirtualBox virtual switches.
  - Registers `_keygate._tcp.local` via Win32 `DnsServiceRegister` while a Private LAN is active and advertises up to 4 endpoints in `keygate-pair-2` (primary Private LAN IP, Tailscale/VPN IP, `<hostname>.local:7390`, secondary LAN IP).
  - **Tailscale coexistence:** if `tailscale serve --bg --tcp=7390 tcp://127.0.0.1:7390` is already active, the bridge leaves the Tailscale IP to `tailscaled` and serves it via `127.0.0.1:7390`. If `tailscale serve` is not configured and the Tailscale adapter is Private, the bridge binds the `100.x` address directly.
  - **Windows Firewall:** the Windows installer adds a Private-profile-only inbound rule for `keygate-bridge.exe` on TCP 7390 restricted to private/CGNAT subnets (`edge=no`). Public and Domain networks remain blocked; if Windows classifies a home Wi-Fi or VPN tunnel as Public, Keygate shows actionable guidance.
- **Custom address / manual override (`endpoints.txt` or in-UI custom address field):**
  Enter an IP or `hostname[:port]` in Keygate's pairing dialog (or edit `endpoints.txt` in Keygate's data directory with 1–4 endpoints, one per line; `#` comments and UTF-8 BOM are handled). When valid, the bridge advertises those endpoints directly and stays loopback-only unless the list names an eligible Private local interface IP. When present but invalid or unreadable, auto-discovery is paused and the error line is shown (click **Use automatic** to back up `endpoints.txt` to `endpoints.txt.bak` and resume auto-discovery).

keygate starts the bridge only while a phone is paired or a pairing is open. A pairing needs the unlocked vault and takes one Windows Hello touch (phone pairing is currently supported by the Windows agent), which writes the phone into the vault file (`VAULT.md`).

## The QR code

One line of text. Single IPv4 endpoints use `keygate-pair-1` (backward compatible); IPv6, DNS hostnames, or multiple endpoints (up to 4, comma-separated) use `keygate-pair-2`:

```
keygate-pair-1|<ipv4>:<port>|<fingerprint>|<secret>
keygate-pair-2|<endpoint1>[,<endpoint2>...]|<fingerprint>|<secret>
```

- `endpoint`: `IPv4:port`, `[IPv6]:port` (no scope ID), or `hostname:port`. The port is required; the bridge listens on 7390.
- `fingerprint`: SHA-256 of the bridge's certificate (DER), base64url without padding.
- `secret`: 32 random bytes, base64url without padding. Valid for one `pair` message, for two minutes.

Vector: address `100.64.0.1:7390`, fingerprint 32 bytes `fb`, secret 32 bytes `01`:

```
keygate-pair-1|100.64.0.1:7390|-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s|AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
```

## Connection

TLS 1.3 (`TLS13_AES_256_GCM_SHA384`, preferring `X25519MLKEM768`). The certificate is self-signed (ECDSA P-384) and made anew for each pairing. **The phone accepts exactly the
certificate with the pinned fingerprint** and checks nothing else about it (no name, no dates, no issuer), but it must
check the handshake signature as TLS requires.

Connections are short: connect, do the work, close. A connection ends 15 seconds after it began, plus the time the bridge
itself waits. After authentication one connection takes at most 8 messages.

### Frames

A 4-byte big-endian length, then that many bytes of UTF-8 JSON: one object with `"v": 1` and `"type"`. Binary fields are
standard base64 with padding. The phone's messages are at most 16 KiB, the bridge's at most 2 MiB. Unknown fields in the
phone's messages are refused; the app should ignore unknown fields in the bridge's.

### Who speaks

The bridge speaks first, on every connection:

```json
{"v":1,"type":"hello","challenge":"<32 random bytes>"}
```

The phone's first message is `auth`, `pair` or `pair_status`. Anything else is denied.

## Signatures of the connection key

ECDSA P-256 with SHA-256, DER encoded, by the phone's **connection key** (no fingerprint needed to use it). The approval key
signs only approvals. The signed bytes, with nothing before or after:

| Message | Bytes |
|---|---|
| `auth` | `"keygate-phone-connect-v1" \|\| 0x00` (25), challenge (32), pairing id (16), certificate fingerprint (32) |
| `pair_status` | `"keygate-phone-pair-status-v1" \|\| 0x00` (29), challenge (32), certificate fingerprint (32) |

Test vectors, checked by `crates/keygate-wire/tests/phone.rs`. Challenge: 32 bytes `01`. Pairing id: 16 bytes `02`.
Fingerprint: 32 bytes `03`. ECDSA signatures differ each time; these two must verify.

Public key (SEC1, uncompressed):

```
046814c9463e8f6f09584703e2920aa142045e38d4831fcd016c7079a859f9d9e7630b377ff256a2f32cc24d3647bc75e923a544fa818fcf62d339170b34abc416
```

`auth`, signed bytes and a signature:

```
6b6579676174652d70686f6e652d636f6e6e6563742d7631000101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020303030303030303030303030303030303030303030303030303030303030303
3046022100a1b631b531be3b82ca4dd6fa4bcfa2d0a9c5e4df39841d07835d4689ad3cc45c0221009cc3cc80abbf1c654bcff74a4f419c790d496cdf478927090309026aa887fe4e
```

`pair_status`, signed bytes and a signature:

```
6b6579676174652d70686f6e652d706169722d7374617475732d76310001010101010101010101010101010101010101010101010101010101010101010303030303030303030303030303030303030303030303030303030303030303
304502205f79078dff9c37d4d62125130bf766bfd3fcc25fe3ce9c6067b5d2f308bb7283022100e0beb123c8746d0aa2076da7ff9b04689b61909c08908a6ba71a69dbd369ce38
```

## Pairing

1. The phone makes its two keys, connects with the QR code's fingerprint and sends:

   ```json
   {"v":1,"type":"pair","secret":"…","approval":"<65-byte point>","connection":"<65-byte point>","name":"Pixel"}
   ```

   `name`: at most 256 bytes. The answer is `{"type":"pairing","state":"waiting","pairing":null}`, or `denied`.
2. The phone computes the 12-character code (`VAULT.md`, "Pairing code"; `keygate_core::pairing`) from the secret, the
   fingerprint, the address **as written in the QR code**, its two points and its name, and shows it. keygate shows its own.
   The user compares and confirms at the PC.
3. The phone asks on new connections, about once a second, signing with its connection key:

   ```json
   {"v":1,"type":"pair_status","signature":"…"}
   ```

   `state` is `waiting`, `confirmed` or `refused`. With `confirmed`, `pairing` holds the 16-byte pairing id: the phone keeps
   it with the fingerprint and the address.

`denied` in answer to `pair_status` means the bridge was restarted or the pairing is long over: start again.

## Authenticated requests

```json
{"v":1,"type":"auth","signature":"…"}      →  {"v":1,"type":"ok"}
```

| Phone sends | Bridge answers |
|---|---|
| `{"type":"list"}` | `state`, below |
| `{"type":"approve","id":"…","choice":0,"signature":"…"}` | `{"type":"result","outcome":"…"}` |
| `{"type":"deny","id":"…"}` | `{"type":"result","outcome":"…"}` |
| `{"type":"push_token","token":"…"}` | `ok`, or `error` `bad` |

`choice`: the window in seconds (900, 3600, 14400, 28800, 72000), or 0 for Once. `signature`: the approval of `APPROVAL.md`,
by the approval key.

| `outcome` | Meaning |
|---|---|
| `signed` | keygate signed the login |
| `refused` | The PC no longer has the request and signed nothing for this ask. Your denial ends like this, and so does a request that keygate withdrew meanwhile, which may still wait at the PC. The app cannot tell these apart |
| `gone` | It was not waiting any more when the message came, or the id is unknown |
| `not_accepted` | keygate did not take the approval: a bad signature, a choice that is not allowed, a key file that changed. The request still waits |
| `no_answer` | keygate did not say within 5 seconds. Ask `list` again |

`push_token`: the FCM registration token, printable ASCII, at most 4096 bytes. Send it after pairing and whenever it changes.

### `state`

```json
{"v":1,"type":"state",
 "vault":{"unlocked_seconds":71000,"missing":0},
 "requests":[{"id":"…","nonce":"…","bind":"…","sign":"…","proof":"kg1.…","command":"ssh.exe host","window":3600,"shared":false,"seconds_left":93}],
 "keys":[{"public":"<32 bytes>","name":"github","servers":[{"name":"github.com","key":"…"}]}],
 "refused":{"key":"<32 bytes>","locked":true,"seconds_ago":12},
 "unlock_seconds":null,
 "endpoints":["192.168.1.10:7390","pc.local:7390"]}
```

- `endpoints`: optional list of up to 4 currently advertised endpoints (`IPv4:port`, `[IPv6]:port`, or `hostname:port`). Paired phones update their saved endpoint hints on authenticated fetches so DHCP or manual address changes propagate without re-pairing (the pinned certificate fingerprint never changes). Omitted when empty; older apps ignore unknown fields.

- `vault.unlocked_seconds`: `null` while locked. `missing`: keys the open vault does not offer.
- `requests[]`: `id` 16 bytes, random, the only name of the request. `nonce`, `bind` (the `session-bind@openssh.com` message,
  or `null`) and `sign` (the SSH agent's sign request) as keygate received them. `proof`: the session tag, or `null` if keygate
  did not take one (none, too old or used before).
  `command`: what the client reported, **unverified**. `window`: the time to offer first, `null` for Once only. `shared`:
  whether a window for this key covers every session on the PC; the approval signs it (`APPROVAL.md`), so the app must show
  it. A bridge older than this field sends none, which reads as `false`.
- `keys[]`: the keys and their pinned servers with keygate's names, so the app can name what it verified. The app keeps the
  list it got at pairing and treats a later change as worth showing.
- `refused`: the latest request that keygate refused without asking the phone, or `null`. `locked` true: the vault and the
  screen were both locked. False: the unlocked vault does not offer the key.
- `unlock_seconds`: a request waits at the PC for the vault to be unlocked, and for how many seconds at most that is still
  so; else `null`. Nothing is said about the request. The app shows "Unlock Keygate on the PC". It ends when the vault is
  unlocked, when the paired phone changes, on a refusal with `locked` true, when nothing waits for it any more
  (denied or given up at the PC), or after 100 seconds. After the unlock the request is in `requests`. A bridge from before this field leaves it out, and an app from before it ignores it.

A request leaves the list when it is answered on either side, or withdrawn because the vault locked. keygate can ask about
the same row again later, under a new `id`; an answer to the old `id` does nothing (`gone`).

**What the app must check itself** before showing a request: `sign` parses as an SSH login for one of its keys; the server is
the one in `bind` with a valid signature; the proof verifies. It builds the signed bytes of `APPROVAL.md` from what it shows
(`keygate-core` does all of this). Nothing else in `state` is proof of anything.

## Errors and limits

`{"v":1,"type":"error","error":"denied"}`: not authenticated, a wrong secret, no pairing open, or not the paired phone any
more; the connection ends. `"bad"`: a message that cannot be read ends the connection too; one that is read but does not
belong there, or a token that cannot be one, gets `bad` and an authenticated connection goes on.

- 8 unproven connections in the loopback pool (`127.0.0.1`, e.g. `tailscale serve`), 8 unproven connections in the direct LAN/VPN pool (capped at 4 per source IP so a single LAN host cannot starve the phone), and 4 authenticated phone connections. A new one closes the oldest of its kind.
- Unproven connections have a 5-second handshake deadline; authenticated connections get 15 seconds. After 5 denials in a minute, each further one is answered a second late. A success is never delayed.

## Push

A FCM data message `{"keygate":"waiting"}`, always the same. It names no key, server, session, command, id or count: the
phone fetches over the tailnet and shows only what it has checked. Its time to live is never longer than what it is about.

| Sent when | Priority | Time to live |
|---|---|---|
| A request is asked | high | As long as it waits |
| A request waits for the unlock | high | 100 s |
| A request was refused for the vault (at most one in three minutes) | high | 100 s |
| A request ended without an answer from the phone (answered at the PC, withdrawn, signed through a window) | normal | What was left of it |
| The wait for the unlock ended and nothing is asked of the phone | normal | What was left of it |

The last two make a notification go. They are of normal priority because Android holds back an app whose urgent messages
show nothing, so an idle phone may get them only when it is next awake. A message of less than a second is not sent.

By default, the bridge sends wake-up pings to the stateless Keygate Push Relay (`https://push.keygate.universalsoftware.org/v1/wake`),
which forwards only `{"keygate":"waiting"}` to FCM (or APNs on iOS when enabled) with zero SSH metadata. Two optional
files in keygate's folder override the default route (both fail closed if present and unreadable or malformed):

1. **`push-service-account.json`**: a service account for the user's own Firebase project (FCM HTTP v1 API). When present,
   the bridge talks directly to `oauth2.googleapis.com` and `fcm.googleapis.com` and never uses the relay.
2. **`push-relay.txt`**: either `off` (disables push completely) or a custom `https://` relay URL (no credentials, query,
   or fragment).

All push requests use TLS verified by the OS trust store with redirects disabled. keygate's window says "Notifications not
set up" while push is disabled, the phone's token is missing, or the push route rejected the token as belonging to another
app/project; everything else works without push.

## Files in keygate's folder

| File | Content | Protection |
|---|---|---|
| `bridge-cert` | The TLS certificate and its private key | DPAPI, this user. Made per pairing, deleted with the phone |
| `push-token` | Pairing id and FCM token | DPAPI, this user. Deleted with the phone or when FCM says it is gone |
| `push-service-account.json` | Optional Google credential for direct self-hosted FCM | None. Overrides the default relay (fails closed if invalid) |
| `push-relay.txt` | Optional custom `https://` relay URL or `off` | None. Overrides the default relay when `push-service-account.json` is absent |
| `endpoints.txt` | Optional 1–4 advertised endpoints (`IPv4:port`, `[IPv6]:port`, `hostname:port`) | None. Used when `bridge-mode.txt` is `custom` (or absent with `endpoints.txt` present); pauses auto-discovery with an error if invalid |
| `bridge-mode.txt` | Persisted connection mode (`auto`, `vpn`, or `custom`) chosen in Step 1 of pairing | None. Enforces LAN+VPN, VPN-only (no LAN bind or mDNS), or custom address across restarts |

The QR code's secret is never written or logged.

## Between keygate and the bridge

The child's stdin and stdout: anonymous pipes that no other program can name. The bridge gets those handles and no other of
keygate's, and a job object ends it with keygate. A frame is a 4-byte length, a version byte (3), a message type and fields
(`crates/keygate-wire/src/ipc.rs`), with limits on every one. keygate believes nothing it reads there: unknown request ids
are ignored, messages are taken at most 50 a second, and a bridge that breaks the format or stops reading is ended and
started again after 1, 2, 4 … 60 seconds.
