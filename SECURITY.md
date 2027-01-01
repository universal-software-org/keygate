# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on this repository. Include:

- Affected component (`keygate-core`, `keygate-win`, `keygate-bridge`, `keygate-ssh`, `keygate-app`, `relay`, or Android)
- Clear reproduction steps or proof-of-concept trace
- Expected vs. actual security boundary behavior

## Scope

In scope:
- Bypassing approval rules in `formal/SPEC.md` (signing while locked, bypassing Windows Hello or phone biometric approval, extending windows, signing non-logins or forwarded connections)
- Cryptographic, parsing, or protocol flaws in `keygate-core`, `keygate-wire`, `keygate-win`, `keygate-bridge`, or `keygate-app`
- Process/thread/pipe isolation or memory-safety (`unsafe`/FFI) bugs on Windows, WSL, or Android

Out of scope (documented limitations in `README.md` and `formal/SPEC.md`):
- Administrator/SYSTEM-level attackers on the Windows host
- Malware running inside an already-approved session during an active window
- Same-user Windows Hello prompt phishing
- Availability DoS from a peer able to reach a bound Private LAN/VPN interface or configured TCP forwarder (e.g., `tailscale serve`, WireGuard, or SSH tunnel); `keygate-bridge` binds only `127.0.0.1` plus Private-profile LAN/VPN IPv4 interfaces (Public and Domain networks are excluded and blocked by Windows Firewall), caps direct unproven connections at 4 per source IP (with a separate loopback pool and 5 s handshake deadline), and should not be exposed to untrusted networks

## Cryptographic Posture & Hardware-Keystore Exceptions

- **Bridge ↔ Phone transport:** TLS 1.3 only, restricted to `TLS13_AES_256_GCM_SHA384`, preferring post-quantum hybrid `X25519MLKEM768`, with a pinned self-signed ECDSA P-384 certificate.
- **Warm split-secret unlock reply:** Hybrid ephemeral P-384 ECDH + ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM (software-controlled end-to-end).
- **Update manifests:** ML-DSA-87 signatures over `keygate-update-v2\0` with SHA-512 installer digests.
- **Session proofs (`kg2`):** Ephemeral ECDSA P-384 / SHA-384 (fits within OpenSSH's 320-byte `-o Tag=` budget).
- **At-rest vault & key files:** AES-256-GCM with HKDF-SHA384. On Windows, the deterministic Windows Hello RSA-2048 signature is mixed via HKDF-SHA384 with a local 256-bit DPAPI-protected secret (`hello-salt.bin`), removing offline RSA-2048 as a single point of failure.
- **Hardware-API exceptions (documented boundaries):**
  - **Android StrongBox** caps at **ECDSA P-256** (approval key) and **RSA-2048 OAEP-SHA256** with `MGF1-SHA256` on API 35+ (warm unlock offer key). Both are strictly single-purpose, require per-use strong biometrics, and are wrapped inside PQ-hybrid TLS 1.3; the non-StrongBox TEE `connection` key uses **ECDSA P-384**.
  - **Windows Hello (`KeyCredentialManager`)** is fixed to **RSA-2048**; its output is never exposed over the network, is zeroized immediately after HKDF mixing with the local DPAPI secret, and runs inside a hardened process.
