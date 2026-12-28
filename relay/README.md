# Keygate Push Relay

A tiny, stateless Cloudflare Worker that forwards content-free wake-up pings (`{"keygate":"waiting"}`) from `keygate-bridge` to FCM (and reserves the wire contract for APNs on iOS).

It **never** receives SSH keys, server hostnames, commands, session IDs, or approval outcomes — those travel directly between the PC and phone over Tailscale / private network with pinned TLS 1.3.

## Wire Contract

`POST /v1/wake` (`Content-Type: application/json`, body ≤ 8 KiB)

```json
{"kind":"fcm","token":"<fcm-token>","ttl":42,"quiet":false}
```

- `kind`: `"fcm"` (default if omitted) or `"apns"` (reserved; returns `501` until an Apple App ID is configured).
- `env`: required when `kind` is `"apns"` (`"production"` or `"sandbox"`).
- `ttl`: integer `1..=300` seconds.
- `quiet`: `false` → `HIGH` priority wake-up; `true` → `NORMAL` priority clear.

| Status | Body | Meaning |
|---|---|---|
| `204` | *(empty)* | Accepted by upstream push provider |
| `400` | `{"error":"bad"}` | Malformed request or unknown field |
| `410` | `{"error":"unregistered"}` | Push token is dead; bridge should forget it |
| `422` | `{"error":"wrong_app"}` | Token belongs to a different Firebase project (`SENDER_ID_MISMATCH`) |
| `429` | `{"error":"rate_limited"}` | Per-token (30/min) or per-IP (120/min) limit exceeded |
| `501` | `{"error":"apns_not_enabled"}` | APNs delivery not yet enabled |
| `503` | `{"error":"upstream"}` | Transient upstream or credential failure |

Health check: `GET /healthz` → `200 {"status":"ok"}`.

## Setup & Deployment

1. **Create a least-privilege Firebase service account:**
   - Create a custom IAM role with **only** `cloudmessaging.messages.create` (do not use the default Firebase Admin SDK role).
   - Generate a JSON key file locally (never commit it).

2. **Configure Cloudflare Workers (Paid plan recommended + billing alert):**
   - Point `push.keygate.universalsoftware.org` on your Cloudflare zone (`workers_dev` and `preview_urls` are disabled in `wrangler.toml`).
   - Add a zone-level WAF rate-limiting rule in front of `/v1/wake` so floods are dropped before invoking the Worker.
   - Verify Bot Fight Mode / Browser Integrity Check do not challenge non-browser `ureq` clients on `/v1/wake`.

3. **Upload the secret and deploy:**
   ```bash
   cd relay
   npm ci
   npx wrangler secret put FCM_SERVICE_ACCOUNT_JSON < /path/to/push-service-account.json
   npm run deploy
   ```

4. **Monitor & rotate:**
   - Point a synthetic uptime check at `GET https://push.keygate.universalsoftware.org/healthz`.
   - To rotate credentials: create a new JSON key, run `wrangler secret put FCM_SERVICE_ACCOUNT_JSON`, then revoke the old key in GCP IAM.
   - Emergency kill switch: `npx wrangler secret delete FCM_SERVICE_ACCOUNT_JSON` (returns `503`, app still works manually).

## Local Checks

```bash
cd relay
npm ci
npm test
npm run typecheck
```
