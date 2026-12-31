# Keygate

A hardware-backed SSH agent for Windows (plus experimental CLI agents for Linux and macOS) with per-session approval prompts and optional Android phone approval over any private network.

## Why Keygate?

Keygate started as a focused alternative to running a full password manager (like Bitwarden Desktop's SSH agent) just to gate SSH keys:

- **Tiny footprint:** Native Rust + Win32 instead of an Electron desktop app sitting in the background using hundreds of megabytes of RAM.
- **Approve from your phone:** When an SSH login fires while you're away from your desk — or while your PC is locked — approve or deny it from your Android phone with hardware biometric signing, over Tailscale or your own private network.
- **Per-session, server-pinned approvals:** Unlocking the vault never silently unlocks signing for every process. Approvals can be one-time or scoped to a single `(session, key, pinned server)` window, with no agent forwarding and a formally verified approval state machine.
- **Local-first, no cloud vault required:** Keys stay encrypted on your machine under Windows Hello (TPM) or a FIDO2 key, with no account or cloud sync needed to sign.

## Screenshots

### Windows

| Approval Prompt | Keys | About & Updates |
|---|---|---|
| <img src="docs/images/win-prompt.png" alt="Windows approval prompt" width="240" /> | <img src="docs/images/win-keys.png" alt="Windows Keys page" width="320" /> | <img src="docs/images/win-about.png" alt="Windows About page" width="320" /> |

### Linux

| Approval Prompt | Keys | About |
|---|---|---|
| <img src="docs/images/linux-prompt.png" alt="Linux approval prompt" width="240" /> | <img src="docs/images/linux-keys.png" alt="Linux Keys page" width="320" /> | <img src="docs/images/linux-about.png" alt="Linux About page" width="320" /> |

### Android

| Pairing Welcome | About |
|---|---|
| <img src="docs/images/android-welcome.png" alt="Android welcome screen" width="240" /> | <img src="docs/images/android-about.png" alt="Android About screen" width="240" /> |

## What It Does

- **Hardware-wrapped Ed25519 keys:** Each SSH key is encrypted with AES-256-GCM under a key derived from a deterministic hardware gesture — **Windows Hello (TPM)** on Windows, or a **FIDO2 `hmac-secret` security key** on Linux and macOS (experimental). Key policies (pinned server host keys, default window duration, screen-lock behavior) are authenticated as GCM associated data.
- **One vault, explicit approvals:** Unlocking the vault (1, 4, 8, or 20 hours) enables signing, but **never signs by itself**. Every login still requires approval on the PC (with a hardware touch) or on a paired Android phone (with StrongBox/TEE biometric signing), or an active time-bounded window.
- **Per-session windows:** A window is scoped to one `(session, key, pinned server)` tuple and never extends on use.
  - **WSL2 → Windows:** `keygate-ssh` wraps Windows `ssh.exe`, `scp.exe`, and `sftp.exe` in WSL and attaches a single-use Ed25519 session proof (`-o Tag=…`) from an in-memory, non-dumpable session helper.
  - **Linux (experimental):** `keygate-linux` identifies native callers directly over the Unix domain socket (`SO_PEERCRED`/`SO_PEERPIDFD`) — no SSH wrapper needed. *(macOS currently supports one-time approvals only.)*
- **SSH logins only:** Verifies `session-bind@openssh.com` host-key signatures and refuses forwarded agent connections and non-login signing requests.
- **Optional Android companion app (Windows host):** Connects to `keygate-bridge.exe` over your Private Wi-Fi/Ethernet (with mDNS `<hostname>.local` DHCP resilience), Tailscale, WireGuard, ZeroTier, or a custom address using pinned TLS 1.3 and staggered multi-endpoint failover. Both the PC and the phone independently verify the SSH login, server host key, and session proof. Official builds wake the phone automatically via a stateless push relay that sees zero SSH metadata.
- **Formally verified approval rules:** The core approval state machine (`keygate-core`, `#![forbid(unsafe_code)]`) is specified and exhaustively model-checked in Quint/TLC (`formal/SPEC.md`, `formal/keygate.qnt`).

## Architecture

| Component | Path | Role |
|---|---|---|
| `keygate-core` | `crates/keygate-core` | Pure protocol parser, approval verification, and state machine (`#![forbid(unsafe_code)]`) |
| `keygate-wire` | `crates/keygate-wire` | IPC framing (`keygate` ↔ `keygate-bridge`), JSON framing (`bridge` ↔ phone), and QR v1/v2 encoding |
| `keygate-host` | `crates/keygate-host` | Platform-independent broker, vault, key store, CLI, and view models (`#![forbid(unsafe_code)]`) |
| `keygate-unix` | `crates/keygate-unix` | Shared Unix domain socket server, native peer session identity, hardening, and bridge spawning |
| `keygate-win` | `crates/keygate-win` | Windows agent (`keygate.exe` / `keygate-agent.exe`), Windows Hello, named pipe server, Win32 prompt/UI |
| `keygate-linux` | `crates/keygate-linux` | Linux agent (`keygate-linux`), FIDO2 `hmac-secret` gate, `systemd-logind` fail-closed lock detection |
| `keygate-mac` | `crates/keygate-mac` | Experimental macOS agent (`keygate-mac`), FIDO2 `hmac-secret` gate, Darwin console lock detection |
| `keygate-bridge` | `crates/keygate-bridge` | Delivery-only Private LAN/VPN & loopback TLS 1.3 + optional wake-up push bridge (Windows & Unix) |
| `keygate-ssh` | `crates/keygate-ssh` | WSL wrapper and per-session proof helper |
| `keygate-app` & `android/` | `crates/keygate-app`, `android/` | Android companion app (Kotlin UI + Rust JNI verification core) |
| `relay/` | `relay/` | Stateless Cloudflare Worker push relay (forwards opaque wake-up pings to FCM; zero SSH metadata) |

Detailed specs and docs: [formal/SPEC.md](formal/SPEC.md), [docs/VAULT.md](docs/VAULT.md), [docs/APPROVAL.md](docs/APPROVAL.md), [docs/PROOF.md](docs/PROOF.md), [docs/BRIDGE.md](docs/BRIDGE.md), [docs/APP.md](docs/APP.md), [docs/PLAY_STORE.md](docs/PLAY_STORE.md), [relay/README.md](relay/README.md), [SECURITY.md](SECURITY.md), [PRIVACY.md](PRIVACY.md).

## Requirements

- **Windows 10/11:** Windows Hello (TPM 2.0 + fingerprint or PIN) and OpenSSH for Windows (`C:\Program Files\OpenSSH` or `C:\Windows\System32\OpenSSH`). The built-in Windows `ssh-agent` service must be disabled.
- **WSL2 (optional):** For per-session proofs from WSL to the Windows agent via `keygate-ssh`.
- **Linux:** A FIDO2 security key with `hmac-secret` support (`fido2-tools` / `libfido2`) and `systemd-logind` for screen-lock detection (unknown lock states fail closed).
- **macOS (experimental):** A FIDO2 security key (`brew install libfido2`).
- **Android 13+ / API 33+ (optional):** StrongBox or TEE hardware keystore and a private network path to your PC (same Private Wi-Fi/LAN, Tailscale, WireGuard, ZeroTier, or custom tunnel).

## Install & Update

### Windows
1. Disable the built-in Windows `ssh-agent` service (and any other SSH agent using `\\.\pipe\openssh-ssh-agent`).
2. Download and run **`keygate-setup.exe`** from the [latest GitHub Release](https://github.com/universal-software-org/keygate/releases/latest).
   - Installs `keygate.exe`, `keygate-agent.exe`, and `keygate-bridge.exe` to `C:\Program Files\keygate`, adds Start Menu + Startup shortcuts, registers in Windows **Installed Apps**, and starts Keygate.
   - **To update:** run the new `keygate-setup.exe` (stops the old agent, replaces binaries, and preserves keys, vault, and history in `%LOCALAPPDATA%\keygate`).
   - *(CLI alternative)* PowerShell installer/updater with SHA-256 verification:
     ```powershell
     irm https://github.com/universal-software-org/keygate/releases/latest/download/install.ps1 | iex
     ```
   - **Updating Windows:** Official release builds check for signed `update.txt` manifests once daily (opt-out in **About → Auto-check**). You can also check or update from the **About** page, via `keygate check-update` / `keygate update`, or by re-running `install.ps1`. WinGet manifests can be generated for submission with `scripts/generate-winget.py`.

> **Note on unsigned Windows binaries:** Prebuilt Windows binaries are currently unsigned and may trigger Windows SmartScreen or Defender heuristics. In-app updates verify an Ed25519 signature and SHA-256 hash before starting `keygate-setup.exe`, but UAC will still display "Unknown publisher". You can also verify `SHA256SUMS.txt` (or GitHub build provenance attestations) or build from source.

### Android (optional, for phone approval with Windows)
> Phone pairing is currently supported by the Windows agent.

1. **Install & auto-update with [Obtainium](https://github.com/ImranR98/Obtainium):**
   - Open Obtainium → **Add App** → enter `https://github.com/universal-software-org/keygate` → **Add** → **Install**.
   - Obtainium tracks GitHub Releases and installs `keygate.apk` updates in place (no re-pairing needed).
   - *(Or download `keygate.apk` directly from Releases and install with `adb install -r keygate.apk`.)*
   - Official APK signing certificate SHA-256: `3002764d49f9e2c181b0a88fa0232100d36ee4414d4c233ca76e38a434c54007`
2. In Keygate on the PC, unlock the vault and click **Pair a phone**:
   - **Step 1 — Choose connection mode** (saved in `bridge-mode.txt`):
     - **Automatic (Private Wi-Fi + VPN)** *(recommended)*: automatically binds your Private Wi-Fi/Ethernet (with mDNS `<hostname>.local`) and active Private VPNs (Tailscale, WireGuard, ZeroTier). Public and Domain/work networks stay blocked by both the bridge and the installer's Private-only Windows Firewall rule.
     - **VPN only**: never binds LAN interfaces or registers mDNS; uses only your Private VPN tunnel (coexists seamlessly with `tailscale serve --bg --tcp=7390 tcp://127.0.0.1:7390` if already configured, or binds Tailscale's `100.x` IP directly).
     - **Custom address**: enter an IP or `hostname[:port]` (saved to `endpoints.txt` in `%LOCALAPPDATA%\keygate`) for a manual VPN or port forward.
   - **Step 2 — Scan QR code:** scan the QR code in the Android app and compare the 12-character code before confirming with Windows Hello. Paired phones automatically refresh endpoint hints on authenticated fetches to survive DHCP IP changes.

> **Note on push notifications:** Official Play Store (`.aab`) and GitHub Release / Obtainium (`.apk`) builds include Firebase config and wake up automatically via the stateless Keygate Push Relay (`https://push.keygate.universalsoftware.org/v1/wake`), which forwards only an opaque `{"keygate":"waiting"}` ping with zero SSH metadata. To self-host, drop your own `push-service-account.json` (direct to Google) or `push-relay.txt` (custom `https://` URL, or `off` to disable push) in Keygate's data directory. See [PRIVACY.md](PRIVACY.md) and [docs/PLAY_STORE.md](docs/PLAY_STORE.md).

### Linux *(Experimental CLI preview)*
> **Experimental:** Terminal-based approval UI only (`unlock`, `lock`, `once <id>`, `window <id> <15m|1h|4h|8h|20h>`, `deny <id>` on stdin); no desktop GUI or phone pairing UI yet.

1. Download `keygate-linux-x86_64.tar.gz` from the [latest GitHub Release](https://github.com/universal-software-org/keygate/releases/latest) (or build from source) and install `keygate-linux` and `keygate-bridge` to a root-owned directory such as `/usr/local/bin`.
2. Import an **unencrypted** OpenSSH Ed25519 key (using `--host` requires an unhashed `ssh-ed25519` entry in `~/.ssh/known_hosts` and confirms via `/dev/tty`):
   ```bash
   keygate-linux import --comment work --host server.example < ~/.ssh/id_ed25519
   ```
3. Start the agent in a terminal: `keygate-linux run --pipe agent.sock` (listens on `$XDG_RUNTIME_DIR/keygate/agent.sock`, mode `0600` inside a `0700` directory). Type `unlock` to unlock the vault with your FIDO2 key, then `once <id>`, `window <id> <15m|1h|4h|8h|20h>`, or `deny <id>` when requests arrive.
4. Point SSH at the socket in `~/.ssh/config` (note the braces around `${XDG_RUNTIME_DIR}`, required by OpenSSH, and `ControlMaster no` so multiplexed sockets cannot bypass the agent):
   ```sshconfig
   Host *
       IdentityAgent ${XDG_RUNTIME_DIR}/keygate/agent.sock
       ControlMaster no
   ```

### macOS *(Experimental CLI preview)*
> **Experimental:** Terminal-based approval UI only (no desktop GUI or phone pairing UI yet), **one-time approvals only** (per-session windows are not yet implemented on macOS), and prebuilt binaries are unsigned (no Keychain app-bound isolation or full hardened-runtime memory protection). Uses a FIDO2 security key (`brew install libfido2`) and fail-closed Darwin console lock detection.

1. Download `keygate-macos-arm64-experimental.tar.gz` from Releases (or build with `cargo build --release --locked -p keygate-mac -p keygate-bridge`).
2. Import an unencrypted OpenSSH Ed25519 key, run `keygate-mac run --pipe agent.sock`, type `unlock` to unlock the vault, and point `IdentityAgent` in `~/.ssh/config` at the printed socket path with `ControlMaster no`.

### WSL (optional, for per-session proofs)
Downloads `keygate-ssh`, verifies `SHA256SUMS.txt`, installs to `~/.local/lib/keygate/keygate-ssh`, and symlinks `~/.local/bin/{ssh.exe,scp.exe,sftp.exe}`:

```bash
# Install or update to the latest GitHub Release (skips download if already up to date)
curl -fsSL https://github.com/universal-software-org/keygate/releases/latest/download/install-wsl.sh | bash

# Or run locally (supports --channel stable|nightly, --version v0.1.0, --from-dir DIR, --uninstall)
bash scripts/install-wsl.sh
```

Override the OpenSSH directory with `KEYGATE_SSH_DIR` if your `ssh.exe` is not in `C:\Program Files\OpenSSH` or `C:\Windows\System32\OpenSSH`.

## Building from Source

### Rust (Windows, Linux, macOS, WSL)
```bash
# Linux native agent + bridge
cargo build --release --locked -p keygate-linux -p keygate-bridge

# macOS experimental agent + bridge (on macOS)
cargo build --release --locked -p keygate-mac -p keygate-bridge

# WSL wrapper (Linux)
cargo build --release --locked -p keygate-ssh

# Windows binaries (cross-compiled from WSL/Linux with mingw-w64)
bash scripts/build-dist.sh
```

### Android APK & Push Relay
```bash
# Android APK without push notifications (no Firebase project required)
bash android/build.sh

# Android APK with FCM push notifications (using your own Firebase project)
bash android/build.sh --google-services /path/to/google-services.json

# Stateless Cloudflare Worker push relay (tests & typecheck)
cd relay && npm ci && npm test && npm run typecheck
```

## Verification & Tests

```bash
# Spec lock & proof-bypass check
python3 scripts/check-spec-lock.py --lock-file formal/spec.lock --expect formal/SPEC.md --expect formal/keygate.qnt

# Dependency & license check
cargo deny check

# Copy-paste check: fails on code copied since lint-ratchet.json was recorded (requires Node; `--update` after removing a copy)
python3 scripts/lint_ratchet.py

# Rust unit, integration, and property tests
cargo test --locked -p keygate-core -p keygate-wire -p keygate-unix -p keygate-linux -p keygate-ssh -p keygate-bridge -p keygate-app
cargo test --locked -p keygate-host --tests

# End-to-end OpenSSH test (requires Python paramiko; pass `keygate-mac` on macOS)
bash scripts/e2e-linux.sh

# Push relay tests & typecheck
(cd relay && npm ci && npm test && npm run typecheck)

# Full Quint/TLC formal verification (requires Java 21+ and Node)
bash scripts/verify-formal.sh
```

## Threat Model & Non-Goals

Keygate is designed to stop unauthorized SSH logins by other processes, forwarded servers, or unapproved agent sessions, and to harden its own memory and threads against same-user tampering. It **does not** stop:

- Malware running inside an already-approved session during an open window (or escalating to root in WSL).
- Hardware-prompt phishing by another process of the same user (only approve Windows Hello / FIDO2 prompts that appear immediately after clicking in Keygate).
- Stealing a single-use WSL session proof before its first use (it works once; the real command falls back to a prompt).
- SSH connection multiplexing (`ControlMaster`/`ControlPersist`) reusing an already-authenticated connection without contacting the agent — disable `ControlMaster` for Keygate hosts.
- An administrator or kernel-level attacker on the host.
- Actions taken after an SSH login succeeds (one approval covers that login).

See [SECURITY.md](SECURITY.md) for vulnerability reporting and the full threat model, and [PRIVACY.md](PRIVACY.md) for what the push relay does and does not see.

## License

MIT — see [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
