# Privacy Policy — Keygate

*Last updated: December 28, 2026*

Keygate (`org.universalsoftware.keygate`) is an open-source companion app for approving SSH logins on your own computer over your private network (such as Tailscale or WireGuard).

## What Data Never Leaves Your Devices

- **SSH keys and signatures:** Private SSH keys stay in your computer's vault. Approval keys stay in your phone's hardware keystore (StrongBox / TEE on Android; Secure Enclave on iOS).
- **SSH login details:** Hostnames, server host keys, commands, session proofs, approval windows, and allow/deny decisions travel **only** directly between your computer and your phone over pinned TLS 1.3 on your private network. They are never sent to Universal Software, Cloudflare, Google, or Apple.
- **Camera frames:** The camera permission is used solely to scan the local pairing QR code on-device. Images are processed in memory and never stored or transmitted.
- **No ads, analytics, or tracking:** Keygate contains no advertising SDKs, behavioral analytics, or third-party crash reporters.

## Push Notifications (Optional Wake-Up Relay)

To wake your phone when an SSH login waits on your computer, `keygate-bridge` sends a content-free wake-up ping (`{"keygate":"waiting"}`) through the stateless Keygate Push Relay (`https://push.keygate.universalsoftware.org/v1/wake`, hosted on Cloudflare Workers) to Google Firebase Cloud Messaging (FCM) on Android (and Apple Push Notification service (APNs) on iOS when supported).

- **What is processed:** Your device's push registration token (and Firebase Installation ID on Android), your computer's IP address, and the timestamp of each wake-up ping.
- **What is not processed:** Zero SSH metadata (no server names, keys, commands, or counts).
- **Retention:** The relay is stateless, disables request logging, and hashes push tokens in memory solely for short-window (60-second) abuse rate limiting. No push tokens or ping histories are stored in any database.
- **Opting out or self-hosting:**
  - Create a file named `push-relay.txt` containing `off` in Keygate's data directory on your computer to disable push pings completely (you can still open the app to approve requests manually).
  - Put your own relay URL in `push-relay.txt`, or place your own `push-service-account.json` in Keygate's data directory to send directly to Google FCM without using the Keygate relay.

## Automatic Update Checks (Windows, Opt-Out)

Official Windows release builds of Keygate check for newer versions once every 24 hours (starting 60 seconds after launch) by having `keygate-bridge.exe` fetch a signed `update.txt` manifest over HTTPS from GitHub Releases (`https://github.com/universal-software-org/keygate/releases/latest/download/update.txt`). `keygate-agent.exe` itself makes zero network requests.

- **What is sent:** A standard HTTPS GET request with a generic `User-Agent: keygate-updater` header (no installed version, device ID, or SSH metadata). GitHub receives your IP address and the request timestamp.
- **Opting out:** Open **About** in Keygate and toggle **Auto-check: Off** (or set `auto_check=false` in `%LOCALAPPDATA%\keygate\update-state.txt`). Development builds never check automatically.

## Data Deletion

Keygate has no user accounts or server-side profiles. Unpairing your phone or uninstalling the app deletes all local pairing data and invalidates the device's push token.

## Contact

Questions or privacy inquiries: open an issue or security advisory at <https://github.com/universal-software-org/keygate>.
