# Play Store & Obtainium Release Checklist

This guide documents how to release Keygate (`org.universalsoftware.keygate`) to both **Google Play Store** (`keygate.aab`) and **GitHub Releases / Obtainium** (`keygate.apk`) with a **single shared signing identity** and working push notifications.

## Rollout Order

1. Deploy `relay/` to `https://push.keygate.universalsoftware.org/v1/wake` (see `relay/README.md`) and verify `GET /healthz`.
2. Release the updated desktop `keygate-bridge` (which uses the relay by default) **before** publishing the Firebase-enabled Android APK/AAB, so phones do not register tokens that older bridges cannot use.
3. Enroll `release.p12` in Play App Signing and publish `keygate.aab` to Play Console.

## 1. Signing Key Split (Shared Play + Obtainium Identity)

Both Play Store and Obtainium installs must be signed with the same app signing key (`release.p12`, RSA 4096) so users can move between them without losing paired keys.

1. **Before uploading your very first `.aab` to Play Console:**
   - In Play Console → **Test and release → Setup → App signing**, choose **Change app signing key** (do **not** let Google generate a new default key) and upload your existing `release.p12` (using Google's PEPK tool as guided in Play Console).
   - **Never** accept Play's later **Upgrade key** prompt — that creates a separate key for Android 17+ installs and breaks parity with Obtainium.
2. **Generate a separate Play upload key** (resettable if compromised):
   ```bash
   KEYGATE_ANDROID_KEYS=/path/to/play-upload-keys bash android/make-release-key.sh
   ```
   Upload the upload key's public certificate to Play Console as your **Upload key**.
3. **Store GitHub Actions secrets & variables** (in a protected environment limited to `v*` tags):
   - Secrets:
     - `ANDROID_KEYSTORE_BASE64` / `ANDROID_KEYSTORE_PASSWORD` — existing `release.p12` (signs `keygate.apk` for Obtainium)
     - `ANDROID_PLAY_UPLOAD_KEYSTORE_BASE64` / `ANDROID_PLAY_UPLOAD_KEYSTORE_PASSWORD` — upload keystore (signs `keygate.aab` for Play Console)
     - `GOOGLE_SERVICES_JSON_BASE64` — base64-encoded `google-services.json` for `org.universalsoftware.keygate`
   - Repository variables (pins certificate SHA-256 digests so `build.sh` fails if a wrong/ephemeral key is used):
     - `ANDROID_APK_CERT_SHA256` — lowercase hex SHA-256 of `release.p12`
     - `ANDROID_AAB_CERT_SHA256` — lowercase hex SHA-256 of the Play upload key
4. Keep an offline encrypted backup of `release.p12` and its password.

## 2. Firebase Project Hardening

- Restrict the Android API key in Google Cloud Console to:
  - Package name: `org.universalsoftware.keygate`
  - SHA-1 fingerprint of `release.p12`
  - APIs: **Firebase Installations API** and **Firebase Cloud Messaging API** only.
- Use a dedicated GCP service account for the relay with a custom IAM role granting **only** `cloudmessaging.messages.create`.

## 3. Building & Uploading a Release

- Tag a strict semantic version `vX.Y.Z` (e.g., `v0.2.0`; prerelease tags are rejected for signed releases so Play `versionCode` is never reused).
- `.github/workflows/release.yml`:
  - Publishes `keygate.apk` (signed with `release.p12`, Firebase enabled) to GitHub Releases for Obtainium.
  - Uploads `keygate.aab` (signed with the Play upload key, Firebase enabled) as a separate workflow artifact named `play-store-aab` (not attached to the public GitHub Release).
- Download `play-store-aab` from the GitHub Actions run and upload `keygate.aab` in Play Console.

## 4. Play Console Store Listing & Data Safety

- **Privacy Policy URL:** Link to `https://github.com/universal-software-org/keygate/blob/main/PRIVACY.md` (and include an in-app link).
- **Data Safety form:**
  - *Does your app collect or share any of the required user data types?* **Yes** (Device or other IDs — FCM registration token & Firebase Installation ID).
  - *Is data encrypted in transit?* **Yes** (HTTPS / TLS 1.3).
  - *Purpose:* **App functionality** (wake-up push notifications). Not used for advertising, marketing, or analytics.
  - *Camera:* Not collected or shared (on-device QR scanning only).
- **App Access / Reviewer Instructions:** Play reviewers do not have a paired PC. Provide a short unlisted demo video showing QR pairing and approval, plus written instructions noting that pairing requires the open-source desktop companion (`keygate`).
- **Account & Verification Checks:**
  - Personal Play accounts created after November 13, 2023 require **12 testers opted into closed testing for 14 consecutive days** before production access.
  - Register `org.universalsoftware.keygate` and its signing certificate for Android developer verification.

## 5. Future Apple App Store / APNs Notes

The wire protocol (`PushKind::Apns`, `PushEnv::Production | Sandbox`) and relay schema (`POST /v1/wake`) are already reserved for iOS:
- Use a **production-only, topic-restricted** APNs `.p8` key (rather than a dual-environment team-wide key).
- Store APNs provider JWTs in Cloudflare KV or a Durable Object (refreshing every 20–50 min) so multiple Worker isolates do not trigger `TooManyProviderTokenUpdates`.
- Send `apns-push-type: alert` (`apns-priority: 10`, generic localized text, `mutable-content: 1`, constant `apns-collapse-id`) for wake-ups and `apns-push-type: background` (`apns-priority: 5`) for `quiet: true`.
- Never treat APNs `BadDeviceToken` as `410 Gone` (it frequently indicates a sandbox/production mismatch); map only APNs `410` / `Unregistered` to `410 Gone`.
