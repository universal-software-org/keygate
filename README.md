# Keygate

A small Windows SSH agent with Windows Hello (TPM) key wrapping, per-session approval prompts, and optional phone approval over Tailscale.

## What It Does

- **TPM-backed Ed25519 keys:** Each SSH key is encrypted with AES-256-GCM under a key derived from a deterministic Windows Hello signature. Key policies (pinned server host keys, default window duration, screen-lock behavior) are authenticated as GCM associated data.
- **One vault, explicit approvals:** Unlocking the vault with Windows Hello (1, 4, 8, or 20 hours) enables signing, but **never signs by itself**. Every login still requires approval on the PC (with Windows Hello) or on a paired Android phone (with StrongBox/TEE biometric signing), or an active time-bounded window.
- **Per-session windows (WSL):** `keygate-ssh` wraps Windows `ssh.exe`, `scp.exe`, and `sftp.exe` in WSL and attaches a single-use Ed25519 session proof (`-o Tag=…`) from an in-memory, non-dumpable session helper verified via `SO_PEERCRED`/`SO_PEERPIDFD`. A window is scoped to one `(session, key, pinned server)` tuple and never extends on use.
- **SSH logins only:** Verifies `session-bind@openssh.com` host-key signatures and refuses forwarded agent connections and non-login signing requests.
- **Optional Android companion app:** Connects to `keygate-bridge.exe` over Tailscale (`tailscale serve --bg --tcp=7390 tcp://127.0.0.1:7390`) with pinned TLS 1.3. Both the PC and the phone independently verify the SSH login, server host key, and session proof.
- **Formally verified approval rules:** The core approval state machine (`keygate-core`, `#![forbid(unsafe_code)]`) is specified and exhaustively model-checked in Quint/TLC (`formal/SPEC.md`, `formal/keygate.qnt`).

## Architecture

| Component | Path | Role |
|---|---|---|
| `keygate-core` | `crates/keygate-core` | Pure protocol parser, approval verification, and state machine (`#![forbid(unsafe_code)]`) |
| `keygate-wire` | `crates/keygate-wire` | IPC framing (`keygate` ↔ `keygate-bridge`) and JSON framing (`bridge` ↔ phone) |
| `keygate-host` | `crates/keygate-host` | Platform-independent broker, vault, key store, CLI, and view models (`#![forbid(unsafe_code)]`) |
| `keygate-unix` | `crates/keygate-unix` | Shared Unix domain socket server, native peer session identity (`SO_PEERCRED`/`LOCAL_PEERPID`), hardening, and bridge spawning |
| `keygate-win` | `crates/keygate-win` | Windows agent (`keygate.exe` / `keygate-agent.exe`), Windows Hello, named pipe server, Win32 prompt/UI |
| `keygate-linux` | `crates/keygate-linux` | Linux agent (`keygate-linux`), FIDO2 `hmac-secret` gate, `systemd-logind` fail-closed lock detection |
| `keygate-mac` | `crates/keygate-mac` | Experimental macOS agent (`keygate-mac`), FIDO2 `hmac-secret` gate, Darwin console lock detection |
| `keygate-bridge` | `crates/keygate-bridge` | Delivery-only TLS 1.3 + optional FCM push bridge (Windows & Unix) |
| `keygate-ssh` | `crates/keygate-ssh` | WSL wrapper and per-session proof helper |
| `keygate-app` & `android/` | `crates/keygate-app`, `android/` | Android companion app (Kotlin UI + Rust JNI verification core) |

Detailed specs: `formal/SPEC.md`, `docs/VAULT.md`, `docs/APPROVAL.md`, `docs/PROOF.md`, `docs/BRIDGE.md`, `docs/APP.md`.

## Requirements

- **Windows 10/11** with Windows Hello (TPM 2.0 + fingerprint or PIN) and OpenSSH for Windows (`C:\Program Files\OpenSSH` or `C:\Windows\System32\OpenSSH`). The Windows `ssh-agent` service must be disabled.
- **WSL2** (optional, for per-session proofs via `keygate-ssh`).
- **Android 13+ (API 33+)** with StrongBox or TEE hardware keystore and **Tailscale** (optional, for phone approvals).

## Building from Source

### Rust (Windows binaries & WSL wrapper)
```bash
# WSL wrapper (Linux)
cargo build --release --locked -p keygate-ssh

# Windows binaries (cross-compiled from WSL/Linux with mingw-w64)
bash scripts/build-dist.sh
```

### Android APK
```bash
# Without push notifications (no Firebase project required)
bash android/build.sh

# With FCM push notifications (using your own Firebase project)
bash android/build.sh --google-services /path/to/google-services.json
```

> **Note on push notifications:** Official Play Store (`.aab`) and GitHub Release / Obtainium (`.apk`) builds include Firebase config and wake up automatically via the stateless Keygate Push Relay (`https://push.keygate.universalsoftware.org/v1/wake`), which forwards only an opaque `{"keygate":"waiting"}` ping with zero SSH metadata. To self-host, drop your own `push-service-account.json` (direct to Google) or `push-relay.txt` (custom `https://` URL, or `off` to disable push) in Keygate's data directory. See [PRIVACY.md](PRIVACY.md) and [docs/PLAY_STORE.md](docs/PLAY_STORE.md).

> **Note on unsigned Windows binaries:** Prebuilt Windows binaries are currently unsigned and may trigger Windows SmartScreen or Defender heuristics. Verify `SHA256SUMS.txt` or build from source.

## Install & Update

### Windows
1. Disable the built-in Windows `ssh-agent` service (and any other SSH agent using `\\.\pipe\openssh-ssh-agent`).
2. Download and run **`keygate-setup.exe`** from the [latest GitHub Release](https://github.com/universal-software-org/keygate/releases/latest).
   - Installs `keygate.exe`, `keygate-agent.exe`, and `keygate-bridge.exe` to `C:\Program Files\keygate`, adds Start Menu + Startup shortcuts, registers in Windows **Installed Apps**, and starts Keygate.
   - **To update:** run the new `keygate-setup.exe` (stops the old agent, replaces binaries, and preserves keys, vault, and history in `%LOCALAPPDATA%\keygate`).
   - *(CLI alternative)* PowerShell installer/updater with SHA-256 verification:
     ```powershell
     irm https://raw.githubusercontent.com/universal-software-org/keygate/main/scripts/install.ps1 | iex
     ```

### Android (optional, for phone approval)
1. Expose the loopback bridge (`127.0.0.1:7390`) over your private network or VPN (never public Funnel):
   - **With Tailscale (automatic):**
     ```powershell
     tailscale serve --bg --tcp=7390 tcp://127.0.0.1:7390
     ```
   - **Without Tailscale (WireGuard, ZeroTier, SSH tunnel, or any TCP pass-through forwarder):**
     Create `endpoints.txt` in Keygate's data directory (`%LOCALAPPDATA%\keygate` on Windows, `~/.local/share/keygate` on Linux, `~/Library/Application Support/Keygate` on macOS) with 1–4 endpoints (`IPv4:port`, `[IPv6]:port`, or `hostname:port`), one per line. The bridge stays on `127.0.0.1:7390` and advertises those endpoints without requiring Tailscale.
2. **Install & auto-update with [Obtainium](https://github.com/ImranR98/Obtainium):**
   - Open Obtainium → **Add App** → enter `https://github.com/universal-software-org/keygate` → **Add** → **Install**.
   - Obtainium tracks GitHub Releases and installs `keygate.apk` updates in place (no re-pairing needed).
   - *(Or download `keygate.apk` directly from Releases and install with `adb install -r keygate.apk`.)*
   - Official APK signing certificate SHA-256: `3002764d49f9e2c181b0a88fa0232100d36ee4414d4c233ca76e38a434c54007`
3. In Keygate on the PC, unlock the vault, click **Pair a phone**, scan the QR code in the app, and compare the 12-character code before confirming.

### Linux
Requires a FIDO2 security key with `hmac-secret` support (`fido2-tools` / `libfido2`) and `systemd-logind` for screen-lock detection (unknown lock states fail closed).

1. Download `keygate-linux-x86_64.tar.gz` from the [latest GitHub Release](https://github.com/universal-software-org/keygate/releases/latest) (or build with `cargo build --release --locked -p keygate-linux -p keygate-bridge`) and install `keygate-linux` and `keygate-bridge` to a root-owned directory such as `/usr/local/bin`.
2. Import a key: `keygate-linux import --comment work --host server.example < ~/.ssh/id_ed25519`
3. Start the agent: `keygate-linux run --pipe agent.sock` (listens on `$XDG_RUNTIME_DIR/keygate/agent.sock`, mode `0600` inside a `0700` directory).
4. Point SSH at the socket in `~/.ssh/config` (and disable `ControlMaster` so multiplexed sockets cannot bypass the agent):
   ```sshconfig
   Host *
       IdentityAgent $XDG_RUNTIME_DIR/keygate/agent.sock
       ControlMaster no
   ```
   Native Linux sessions are identified directly by `keygate-linux` via `SO_PEERCRED`/`SO_PEERPIDFD` — no `keygate-ssh` wrapper is needed.

### macOS *(Experimental)*
> **Experimental:** Prebuilt macOS binaries are currently unsigned and do not receive Apple Keychain app-bound isolation or full hardened-runtime memory protection. Uses a FIDO2 security key (`brew install libfido2`) and fail-closed Darwin console lock detection.

1. Download `keygate-macos-arm64-experimental.tar.gz` from Releases (or build with `cargo build --release --locked -p keygate-mac -p keygate-bridge`).
2. Import a key and run `keygate-mac run --pipe agent.sock`, then point `IdentityAgent` in `~/.ssh/config` at the printed socket path with `ControlMaster no`.

### WSL (optional, for per-session proofs)
Downloads `keygate-ssh`, verifies `SHA256SUMS.txt`, installs to `~/.local/lib/keygate/keygate-ssh`, and symlinks `~/.local/bin/{ssh.exe,scp.exe,sftp.exe}`:

```bash
# Install or update to the latest GitHub Release
curl -fsSL https://raw.githubusercontent.com/universal-software-org/keygate/main/scripts/install-wsl.sh | bash

# Or run locally (supports --version v0.1.0, --from-dir DIR, --uninstall)
bash scripts/install-wsl.sh
```

Override the OpenSSH directory with `KEYGATE_SSH_DIR` if your `ssh.exe` is not in `C:\Program Files\OpenSSH` or `C:\Windows\System32\OpenSSH`.

## Verification & Tests

```bash
# Spec lock & proof-bypass check
python3 scripts/check-spec-lock.py --lock-file formal/spec.lock --expect formal/SPEC.md --expect formal/keygate.qnt

# Dependency & license check
cargo deny check

# Rust unit, integration, and property tests
cargo test --workspace --exclude keygate-win
cargo test -p keygate-win --tests

# Full Quint/TLC formal verification (requires Java 21+ and Node)
bash scripts/verify-formal.sh
```

## Threat Model & Non-Goals

Keygate is designed to stop unauthorized SSH logins by other processes, forwarded servers, or unapproved agent sessions, and to harden its own memory/threads against same-user tampering. It **does not** stop:

- Malware running inside an already-approved session during an open window (or escalating to root in WSL).
- Windows Hello prompt phishing by another process of the same user (only approve Hello prompts that appear immediately after clicking in Keygate).
- Stealing a single-use session proof before its first use (it works once; the real command falls back to a prompt).
- An administrator or kernel-level attacker on the host.
- Actions taken after an SSH login succeeds (one approval covers that login).

## License

MIT — see [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
