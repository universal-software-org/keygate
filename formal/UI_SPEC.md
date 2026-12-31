# keygate UI IPC rules

**Status: approved by the user on 2026-12-30 (revised for vault lock and broker-owned row closure).** This file and `ui.qnt`
are locked by hash in `spec.lock`, and the code has to follow them. A failing check is never fixed by loosening a rule.

The desktop UI (`keygate-ui`) runs as an on-demand child process spawned by the agent over inherited pipes (never a socket).
The agent remains the sole authority over waiting requests (`SPEC.md` and `crates/keygate-host/src/waiting.rs`): the UI only
renders snapshots and reports when a layout is visible on screen and when the user clicks. These rules are about the
agent-side UI supervisor (`UiSupervisor`) and the messages crossing the pipe.

**In short:** the 500 ms deaf window starts only after the live UI reports a specific layout is visible on screen, stale or
early clicks are ignored, approvals are rejected while the vault is locked, only the broker permanently closes a request, a
UI crash never approves or denies anything, and no UI process stays alive when idle.

## Words used
- **Session:** one spawned instance of `keygate-ui`, identified by a monotonically increasing `session_id` (`0` means no live UI).
- **Layout generation (`layout_gen`):** a monotonic counter incremented on every layout change (new request arriving, request
  hidden, re-shown, closed or expired, vault lock/unlock, accepted click, or UI respawn).
- **Visible:** a `Visible(session_id, layout_gen)` message emitted by `keygate-ui` only after the frame for `layout_gen` is
  visible on screen.
- **Deaf window (`DEAF`):** 500 ms after `Visible` arrives at the agent for the current `(session_id, layout_gen)`. Clicks
  during this window are rejected.
- **Request:** one pending SSH approval request with a unique `request_id` and expiry time `until`. A request may be
  temporarily hidden on screen lock (`HideRow`) and re-shown on unlock (`ShowRow`) with the same `request_id`, until the
  broker permanently closes it (`Sign`, `Refuse`, or timeout).
- **Main window:** the user-opened 6-page window (`Locked`, `Allowed`, `History`, `Keys`, `Phone`, `About`).

## Rules

| # | Name in the model | Rule | What it prevents |
|---|---|---|---|
| 1 | `visibleBeforeDeaf` | `visible_at` is set only when the agent receives `Visible(session_id, layout_gen)` matching the live `session_id` and current `layout_gen`, never on request arrival or spawn. | A slow UI cold start silently burning through the 500 ms click guard before frame 1 is painted. |
| 2 | `deafBlocksClick` | Any `Click` received before `Visible` for the current `(session_id, layout_gen)`, or with `now < visible_at + DEAF`, is rejected and changes nothing. | Accidental approval on frame 1 or right after a layout shift. |
| 3 | `exactGenerationOnly` | A `Click(session_id, request_id, layout_gen, action)` is accepted only if `session_id` is the live UI, `layout_gen` equals the current layout generation, and `request_id` is open and unexpired. Every layout change increments `layout_gen` and clears `visible_at`. | Clicking a button at the exact moment a second request arrives, the vault locks, or the layout shifts. |
| 4 | `crashMeansNoAnswer` | UI exit, crash, or broken pipe never approves, denies, or closes any open request; it clears `live_session` and `visible_at`, and respawning starts a new `session_id` and `layout_gen` with a fresh `DEAF` wait. | A crashed or killed UI causing an accidental approval or leaving requests unanswerable. |
| 5 | `oldSessionIgnored` | Any delayed or buffered `Visible` or `Click` from a dead or previously quit `session_id` is ignored. | Stale pipe bytes from a prior UI process answering a new prompt. |
| 6 | `noStaleApproval` | Only broker closure or expiry permanently closes a request; a closed or expired request can never be accepted by a late `Click` and never re-opens. Forwarding an accepted click does not itself close the request (so partial multi-key Hello failures keep remaining rows alive). | Racing a phone approval, timeout, or lock against a local click, or prematurely dropping rows the core still holds open. |
| 7 | `exitWhenIdle` | Whenever no requests are open on screen and the main window is closed, the agent sends `Quit` to the UI, clears `live_session` and `visible_at`, and ignores further events from that session. | Leaked GUI processes holding RAM while Keygate is idle. |
| 8 | `mainDoesNotApprove` | Opening or closing the main window never approves, denies, or closes any waiting request. | Main-window lifecycle leaking into prompt approval decisions. |
| 9 | `lockedBlocksApprove` | While the vault is locked, approve clicks (`Once`, `Window`, `ApproveTicked`) are rejected; deny clicks remain allowed. Toggling vault lock while requests are open increments `layout_gen` and clears `visible_at`. | A pre-lock click approving or dismissing a row while `Machine` ignores it under a locked vault. |

## What is assumed of `keygate-ui` and the OS
The agent does not trust the UI to enforce the deaf window, vault lock, or expiry, but the overall UX relies on:
- Inherited anonymous pipes (`stdin`/`stdout`) with no connectable socket, and process hardening on the UI child.
- `keygate-ui` emitting `Visible(session_id, layout_gen)` only after the frame for `layout_gen` is actually painted on screen.
- Non-activating prompt display where the OS permits (`WS_EX_NOACTIVATE` on Windows, `NSPanel` on macOS, notification fallback on strict Wayland) and swallowing stray `Space`/`Enter` keys.
- `keygate-core` and `keygate-host` enforcing all cryptographic and approval rules (`SPEC.md`).

## What the model covers
Exhaustive TLC exploration over all interleavings up to `MAX_NOW = 3`, `ASKS = 2` requests, `MAX_SESSIONS = 2` UI spawns,
`DEAF = 1`, `ASK_TIME = 2`:
- Request arrivals (including a second request arriving mid-prompt and bumping `layout_gen`).
- Temporary screen-lock hide (`hideRow`) and unlock re-show (`reshowRow`) of the same `request_id`.
- Vault lock and unlock (`setLocked`) while requests are waiting on screen.
- UI spawning on demand, emitting `Visible` (including delayed `Visible` from old sessions/generations), and emitting `Click`
  (both approve and deny) at any time (before `Visible`, during `DEAF`, after `DEAF`, while locked, with stale `layout_gen`,
  from a dead `session_id`, or on a closed/expired request).
- Broker closures (`closeExternal`) and expiry (`tick`).
- Mid-prompt UI crash and delayed respawn with a fresh `session_id`, `layout_gen`, and `DEAF` window.
- Main window open/close interleaved with prompts and idle exits.

## What it leaves out
- Binary framing limits (`keygate-wire::read_frame` and `codec`, Kani-verified separately).
- Hardware prompts (Windows Hello foreground handoff, FIDO2 touch) and phone pairing/bridge delivery (`BRIDGE_SPEC.md`).
- Rendering details (Slint software renderer, DPI, theme, AccessKit tree) and exact respawn backoff durations.

## Running it
`bash scripts/verify-ui-formal.sh` (or `bash scripts/verify-ui-formal.sh --draft` before locking in `spec.lock`; requires Java 21+ and Node).
It checks the locked spec, exhaustively verifies all 9 rules (`0 states left on queue`), confirms reachability of all key
scenarios, and proves deliberate mutations break the exact rule meant to catch them.
