# keygate Mobile App State Machine Rules

**Status: approved by the user on 2027-01-01 (warm phone unlock, refresh, and lock-now rules; before that 2026-12-31).** This file and `app.qnt` are locked by hash in `spec.lock`, and
`crates/keygate-app` has to follow them. A failing check is never fixed by loosening a rule.

The mobile app (`crates/keygate-app`, bound to thin native UIs on Android and iOS) owns all screen state, tap guards,
request/approval lifecycle, key/server list confirmation, epoch isolation, and notification redaction. The native shell
renders the current screen and executes platform effects (TLS fetch, Keystore/Secure Enclave signing, biometric prompts,
local storage, system notifications) without making security decisions of its own.

**In short:** buttons do not count for 500 ms after appearing or changing, invalid/unoffered/expired/closed choices are
never signed, late or mismatched biometric results never send an approval, gone or changed requests close immediately and
abandon any active biometric prompt, a changed key/server list is only adopted after being scrolled to the end and confirmed
with biometrics while still current, unpairing clears the stored list and bumps the epoch so stale callbacks change nothing,
only an explicit `Signed` outcome for an approved request is shown as `"Signed"`, and locked-screen notifications never
reveal server or key details.

## Words used
- **Epoch (`epoch`):** a monotonically increasing counter incremented on pairing cancellation and unpairing. Every
  asynchronous effect carries the `epoch` in which it was issued; any callback with a stale `epoch` is dropped and changes
  nothing.
- **Tap guard (`guardSince`, `WAIT`):** 500 ms after buttons appear, move, or what is under them changes (`shown`,
  `openRequest`, `listSeen`, `otherTimes`, `close`, `idle`, `askRemove`, `resumed`). Security-sensitive taps are ignored
  while `now < guardSince + WAIT`.
- **Open request (`open`):** the single request currently shown on the Approval screen, with its `id`, `handle`, `valid`
  flag, `knownServer` flag, `until` deadline, `others` flag, `busy` flag, `fingerActive` flag, `attempt` id, `choice`, and
  `closed` flag.
- **List (`storedList`, `snapList`, `shownList`):** the confirmed list of keys and servers stored on the phone (`0` when
  unpaired or not yet confirmed), the latest list received in a snapshot (`0` when no snapshot is held), and the exact list
  currently displayed on the `Keys` screen.
- **Ending (`ending`):** the outcome heading shown once an approval/denial finishes (`"none"`, `"signed"`, `"ended"`).

## Rules

| # | Name in the model | Rule | What it prevents |
|---|---|---|---|
| 1 | `tapGuardBlocksEarly` | Every screen or button change (`openRequest`, `shown`, `markListSeen`, `otherTimes`, `askRemove`, `back`, `remove`, `rePair`, `showList`, request closure/idle, rejected list confirmation) resets the tap guard. No security-sensitive action (`approve`, `deny`, `otherTimes`, `takeList`, `remove`) succeeds while `now < changedAt + WAIT`. | Tap-jacking or accidental approval right after a screen appears or shifts under the finger, including when a reset is accidentally omitted. |
| 2 | `noSignInvalidOrUnoffered` | Starting biometric signing (`approve`) requires an open, unclosed, idle, unexpired (`now < until`), valid request and a `choice` that was offered (`Once` only for unknown servers; no choices for invalid requests). | Signing an invalid, expired, closed, or unoffered choice (even if the clock passed the deadline before the next UI tick). |
| 3 | `noLateOrStaleSend` | Completing a biometric prompt (`fingerDone`) sends an approval ONLY if `epoch` matches, the request is still open and unclosed, `fingerActive` is true, the callback's `attempt`, `reqId`, `handle`, and `choice` match the active prompt, and `now < until`. | A delayed or abandoned fingerprint from an earlier prompt/handle/epoch completing after timeout, closure, or re-open and sending an approval. |
| 4 | `goneOrChangedClosesAndAbandons` | When a snapshot arrives while a request is open and not yet sent (`!busy || fingerActive`), if the request is gone or its `handle`/validity changed, it closes immediately and abandons any active biometric prompt (`abandonedFinger`). If unchanged, its deadline updates from the snapshot. A new request never replaces the one being read, and a failed fetch clears the snapshot without closing the open request. | Approving a request that already ended or changed on the PC, or silently swapping prompts mid-read. |
| 5 | `noSecondAnswerWhileBusy` | While `busy` is true (biometric prompt active or answer in flight), no second `approve`, `deny`, or `otherTimes` is accepted, and `back` cannot leave the Approval screen. | Double-answering a request or navigating away mid-flight. |
| 6 | `listTakeExactAndSeen` | Adopting a new key/server list (`storedList` changing) happens ONLY on `confirmListDone` for the active confirmation attempt (`confirmPending`, matching `confirmAttempt`, matching `epoch`) of the exact list that was scrolled to the end (`seen == true`), tapped after the tap guard on the current `Keys` visit, and still equals `snapList` at confirmation time. Fetching a snapshot never adopts a list on its own. | Silently trusting a PC-pushed server list, confirming a list before reading it or after the PC changed it again, or a late callback from an earlier visit/attempt adopting a re-opened list. |
| 7 | `epochDropsStaleCallbacks` | Unpairing (`remove`, gated by `Remove` screen + tap guard) increments `epoch`, clears pairing, `storedList`, `snapList`, `snapReq`, and `open`. Any callback (`fetchDone`, `fetchFailed`, `fingerDone`, `confirmListDone`, `answerDone`) with `cbEpoch != epoch` (or while unpaired) is ignored and leaves pairing, stored/snapshot state, open request, and screen unchanged. | Late network or biometric callbacks from a previous pairing mutating the app, re-pairing it, or carrying over an old PC's trusted list after unpair. |
| 8 | `lockScreenRedactsDetails` | On a locked screen (`locked == true`), notification text carries no server name, key name, or refusal detail (`detailShown == false`). A quiet push (`quiet == true`) never shows a notification when none was up, and never shows `Unknown` on a failed fetch. | Leaking SSH hostnames/keys on a locked phone or waking the user for a quiet/failed background fetch. |
| 9 | `onlyPcOutcomeSaysSigned` | `ending == "signed"` occurs ONLY when `answerDone` receives `Outcome::Signed` for an in-flight **approval** (never a denial) in the current `epoch` for the open request — never while sending, on gone/expired closure, on `Refused`/`Gone`/`NotAccepted`/`NoAnswer`, or on network error. | Telling the user a login was signed when the PC did not confirm it. |
| 10 | `warmUnlockGuarded` | Phone vault **Unlock** / **Refresh** (1, 4, 8, or 20h) and **Lock now** (confirmation tap) are gated by the 500 ms tap guard and current `epoch`, cannot start while an approval or list-confirmation biometric prompt is active, and never show the vault as unlocked until the PC confirms via a fresh `state` snapshot. Unlocking or refreshing never approves a waiting request. | Tap-jacking a remote unlock/lock, racing two biometric prompts, stale-epoch vault callbacks mutating state, or falsely displaying an unlocked vault. |

## What is assumed of the native shell
The Rust model enforces all state transitions, guards, and redaction rules, while the native shell (Android/iOS) is
responsible for:
- Keeping `FLAG_SECURE`, overlay hiding (`setHideOverlayWindows` / `filterTouchesWhenObscured`), StrongBox/TEE or Secure
  Enclave non-exportable keys, and TLS 1.3 certificate pinning intact.
- Passing monotonic `now_ms` (counting sleep) and accurate `locked` (keyguard) state.
- Honoring emitted effects faithfully (cancelling `BiometricPrompt` on `AbandonFinger`, deleting keys on `DeleteKeys`,
  persisting pairing updates on `SavePairing`).
- Calling `shown()` whenever the rendered layout or window focus changes.

## What the model covers
Exhaustive TLC exploration over all interleavings up to `MAX_NOW = 2`, `WAIT = 1`, `REQ_TIME = 2`, `MAX_EPOCH = 2`,
`MAX_ATTEMPTS = 2`, 2 request IDs, and 2 list versions:
- Separate monotonic clock advancement (`advanceClock`) and UI tick (`uiTick`), plus `shown()`.
- Snapshot arrivals (`fetchDone`) with valid/invalid, known/unknown server requests, changed handles, disappeared requests,
  updated deadlines, and updated key/server lists, plus failed fetches (`fetchFailed`).
- Approval actions (`approve`, `deny`, `otherTimes`, `back`), multiple pending biometric prompt attempts (`pendingFingers`),
  abandonment on gone/changed requests, late/stale `fingerDone` callbacks across attempts, and all PC outcomes
  (`signed`, `refused`, `gone`, `not_accepted`, `no_answer`, `error`).
- Key/server list scrolling (`markListSeen`), staleness races before and during biometric confirmation (`pendingConfirms`),
  and unpair (`remove`) + re-pair (`rePair`) starting with an empty list (`storedList == 0`).
- Notification generation and quiet-push gating across all 40 `(noticeKind, locked, quiet, up)` combinations.

Note on `answerDone` and cross-epoch prompt races: because `back` is blocked while `open.busy` is true, an in-flight
`answerDone` cannot race an unpair in normal UI flow. Likewise, at `MAX_NOW = 2`, there is not enough discrete time for a
prompt in epoch 1 to be followed by unpair, re-pair, and a second active prompt in epoch 2, so a stale callback arriving
while a second prompt is active in the new epoch is not exercised within the TLC bound. The implementation in
`crates/keygate-app` must check `epoch` on `answerDone`, `fingerDone`, and `confirmListDone`, and must add Rust unit tests
and `scripts/mutate-app.sh` mutants for each before it is considered to follow this spec.

## What it leaves out
- Cryptographic verification of SSH sign requests, session proofs, and ECDSA signatures (verified in `crates/keygate-app/src/check.rs`,
  `SPEC.md`, and `BRIDGE_SPEC.md`).
- QR scanning, pairing flow & pairing cancellation (late `pair()`/`pairStatus()` callback after cancelling is currently
  covered by `ModelTest.anAnswerThatComesAfterCancellingIsDropped` + `scripts/mutate-app.sh`'s `late-answer-taken`, and
  must remain covered in Rust unit tests and `scripts/mutate-app.sh` after migration), and endpoint merging heuristics.
- Platform rendering, TalkBack/VoiceOver accessibility trees, and OS notification channel configuration.

## Running it
`bash scripts/verify-app-formal.sh` (or `bash scripts/verify-app-formal.sh --draft` before locking in `spec.lock`; requires
Java 21+ and Node). It checks the locked spec, exhaustively verifies all 9 rules (`0 states left on queue`), confirms
reachability of all key scenarios, and proves deliberate mutations break the exact rule meant to catch them.
