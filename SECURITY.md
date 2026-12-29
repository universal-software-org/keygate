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
