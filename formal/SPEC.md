# keygate approval rules

**Status: approved by the user on 2027-01-01 (immediate vault/warm sync on key Add/Edit/Restore; before that 2027-01-01: warm split-secret phone unlock).** This file and `keygate.qnt` are locked by
hash in `spec.lock`, and the code has to follow them. A failing check is never fixed by loosening a rule.

keygate holds SSH keys and signs login requests. These rules say when it may sign.

**In short:** the vault is locked or unlocked, for everything. While it is locked, nothing signs. While it is unlocked, each request still
needs your approval, on the PC or on the paired phone, or a window you opened before.

## Words used
- **Session:** one agent thread or terminal, known by an in-memory key pair for that session (held by its WSL helper on Windows, or by keygate itself from kernel-verified peer ancestry on native Unix).
- **Proof:** a single-use message signed by the session's key. It shows which session a request comes from.
- **Hello (hardware touch):** the platform's per-use hardware gesture that derives a deterministic key-wrapping secret (Windows Hello on Windows, FIDO2 `hmac-secret` on Linux, Secure Enclave Touch ID on macOS).
- **Vault:** what holds the keys. One Hello touch unlocks it for the time you pick: 1, 4, 8 or 20 hours. It locks when that time is up, on
  "Lock now" (on the PC or the phone), on "Lock until Hello", and when keygate quits. Locking the screen does not lock it. "Refresh" is one more touch (PC Hello, or phone biometric while warm unlock is armed), which starts the time you pick from now without ending open windows.
- **Warm phone unlock:** an optional capability enabled during pairing (and removable anytime on the PC with Hello). Each PC Hello Unlock or Refresh arms a warm split secret in keygate's process memory for a fixed 72-hour deadline (never extended by the phone), covering the keys sealed at that Hello touch (plus any key added, edited, or restored by a subsequent PC Hello touch while unlocked, minus any removed key). While armed, the paired phone can unlock or refresh the vault for 1, 4, 8 or 20 hours (capped by the 72-hour warm deadline) with one per-use strong biometric touch. "Lock now" keeps warm unlock armed (rotating its epoch so prior replies cannot replay); "Lock until Hello", keygate exit, phone removal, disabling phone unlock, and warm expiry destroy it.
- **Row:** one request waiting for your answer. It is on the PC's screen and on the phone at the same time, and the first answer counts, also a
  denial. While the screen is locked it is only on the phone; while the vault is locked it waits on the PC (if the screen is unlocked) or waits for warm phone unlock (if the screen is locked, warm unlock is armed, and the warm blob offers that key). Otherwise it is refused. It waits at most 100 seconds in all.
- **Click:** on the PC, with the vault unlocked, Once or a time on one row, or "Approve ticked" for several. Each key in it then needs one Hello touch.
- **Phone approval:** on the paired phone, Once or a time for one row, signed with your fingerprint. The signature covers that row, that choice
  and whether the key is shared.
- **Managing a key:** changing its settings, removing it, or putting a removed key back. The vault has to be unlocked, and each needs its own
  Hello touch.
- **Window:** a time during which one session, or every session if the key is shared, may use one key on one server without a new prompt.
- **Shared key:** a key whose setting says that a window opened for it covers every session, not only the one that asked. It is off unless
  you turn it on. Turning it on or off is managing the key.
- **Time:** how long a window lasts: 15 minutes, 1, 4, 8 or 20 hours. Each key has a default, which is the time on its button; a menu
  beside it has the others, shorter and longer.
- **Pinned server:** the only server (by its host key) a key is meant for.

## Rules

| # | Name in the model | Rule | What it prevents |
|---|---|---|---|
| 1 | `signedAsShown` | An approval signs only rows that were shown where you approved them and that you chose there, each only once. On the PC: the rows of that click, with the key you passed Hello for. A row you deny meanwhile is not signed, and cancelling Hello ends the whole click. On the phone: one row, with exactly the choice your fingerprint signed. | You approve a GitHub push and a waiting Tower login, or one that arrived just after your click, gets signed too. Or Once on the phone becomes 20 hours on the way to the PC. |
| 2 | `windowBacked` | Signing without a click needs a window you opened for that same key and server, and for that same session unless the key is shared. It must still be within the time you picked, and not ended by "End all", by the vault locking for whatever reason, by removing the phone or by the lock setting. | One agent using another agent's approval for a key you did not share, or an approval that lives on after it should have ended. |
| 3 | `windowBounded` | A window ends no later than the time you picked, counted from your approval, and never after more than 20 hours. Using it never extends it. | A busy agent keeping a 1-hour window open all day. |
| 4 | `windowTrusted` | A request without a valid proof, or for a server the key isn't pinned to, never opens or uses a window. It can only be approved once. | Unknown programs or servers getting an hour of access. |
| 5 | `loginsOnly` | Forwarded connections and data that isn't an SSH login are never signed, even if approved. | A server you log in to using your keys to reach another one. |
| 6 | `proofOnce` | A proof counts once. | A copied proof being used again. |
| 7 | `noApprovalLocked` | While the screen is locked, no row can be answered on the PC, no click is pending there and nothing can be approved there. The phone can still approve. What still waits on the phone when you unlock the screen is then on the PC as well, where it needs a click and Hello like any other. Open windows keep working if the lock setting is "keep" (the default you chose); if it is "end", there are none while the screen is locked, and the phone cannot open one. | Someone at the locked PC approving a request. |
| 8 | `batchOnceOnly` | Only a time picked on a row itself opens a window, on the PC or on the phone, and only for that row's key and server, and its session unless the key is shared. "Approve ticked" and Once never do. | One click on several rows giving away hours of access. |
| 9 | `nothingLate` | A row is never signed after its time ran out, even if Hello finishes, or the phone's answer arrives, later. | An old request being signed after you stopped expecting it. |
| 10 | `managedKeys` | A removed key never signs, has no windows, and is dropped from the vault and warm unlock. Managing a key signs nothing, refuses everything that waits for that key, also on the phone, and ends its windows. Adding, editing, or restoring a key with PC Hello while the vault is unlocked immediately updates the unlocked vault (and rotates/re-arms warm unlock if armed) for that key without extending any deadline; removing a key never re-admits it. | A removed key that still works, a window that outlives the settings it was opened under, a removed key reappearing after phone unlock, or a Hello touch meant for a settings change approving a login. |
| 11 | `vaultBacked` | Nothing at all is signed while the vault is locked: not by a click, not by the phone, not by a window. Opening the vault requires either a PC Hello touch or a valid warm phone unlock within its chosen time. The phone also cannot use a key that was removed or dropped since the last PC Hello touch for it. An unlocked vault alone never signs anything. | Keygate saying "locked" while an agent can still log in, or unlocking (on PC or phone) counting as approval for the day. |
| 12 | `vaultBounded` | The vault locks no later than the time you picked at its last unlock or refresh (at most 20 hours, and never past the 72-hour warm deadline when opened from the phone). Using it never extends that. While it is locked there are no windows, no click is pending and nothing can be approved on the phone. | Keys staying available for days, or longer than you chose. |
| 13 | `pairedOnly` | A phone you removed approves nothing, unlocks nothing, and nothing waits on it. | A lost or replaced phone that still works. |
| 14 | `rowsVisible` | A request that waits can be answered somewhere: on the PC, on the phone, or waiting for an armed warm phone unlock that offers its key. If that ends, it is refused. | An agent hanging on a request that nobody can see or unlock for. |
| 15 | `warmBounded` | Warm phone unlock is armed only while a phone is paired with phone unlock enabled, only after a PC Hello touch, and never past the fixed 72-hour warm deadline from that Hello touch. A phone unlock or refresh requires a fresh per-epoch biometric proof for the exact chosen time, works at most once per epoch, never extends the warm deadline, never offers removed or stale keys, and never signs a row or opens a window. | Cold unlock from disk, unbounded remote unlock without PC Hello, replayed unlock messages after Lock now, altered unlock durations, or unlocking approving a waiting login. |

A window can end before the time you picked for it, because the vault locks. If you refresh the vault before that, the window keeps its own time.

Pressing Unlock approves nothing, also if a request is waiting: that one still takes a click and its own Hello touch.

If the phone approves a row while the PC asks for Hello for it, the phone's answer counts and the PC's question for that row is off.

A window opened from one row also lets through other waiting rows with the same key and server, and the same session unless the key is
shared (rule 2).

A shared key still needs a valid proof and its pinned server (rule 4): a program without a session gets Once only, also for a shared key.

## What the model covers
Every order of events with 2 sessions, 2 keys (one shared, one not), 2 servers, 3 proofs and 4 time steps, with the lock setting both ways, every choice of rows for a
click or a denial, and either key being changed, removed and put back at any moment. It is searched in two parts:

- **Starting with a phone and a locked vault, 2 requests (warm phone unlock off):** unlocking, refreshing and locking the vault at any moment, removing the phone, and
  messages in its name that arrive late, twice or with another choice than it signed.
- **Starting with a phone and warm phone unlock enabled, 1 request:** PC Hello unlock arming the warm state, soft "Lock now" (on PC or phone) vs hard "Lock until Hello", disabling phone unlock, removing the phone, managing a key across a soft lock, warm expiry, phone unlock and refresh (plus late, replayed, or altered unlock messages), and a request arriving while both screen and vault are locked.
- **Without a phone, 3 requests:** the vault is unlocked at the start and can lock at any moment, but is not unlocked again.

The vault and every window can be given 1 or 2 time steps, standing for a short and a long time; a row waits 2 steps.

## What it leaves out
- Windows Hello, the encryption of the stored keys, and reading SSH messages. These get ordinary tests and fuzzing.
- What the window shows: which rows start ticked, the order of the rows, and that clicks in the first half second don't count.
- A key's default time: it only decides which time the button shows. That no time over 20 hours can be picked gets ordinary tests.
- That "Approve ticked" and the times are really sent as such by the window. The code that receives them is covered.
- What is changed about a key: a new server or name is not in the model, only that a change ends what was open. A new key is
  like one that is put back. The 30 days a removed key is kept, and the one-time backup, get ordinary tests.
- Whether a proof's signature and 30-second expiry are checked correctly. The model starts from "valid" or "not valid".
- **A session that ends.** Its key is gone, so it can make no new proofs. A proof made just before can still be used for up to 30 seconds.
- **Pairing.** The model starts with a phone or without one. That only the user can add one (Hello, and the same code on both screens) gets ordinary
  tests, and so does a new phone after an old one.
- Whether the phone's signature is checked correctly, also that it covers whether the key is shared. The model starts from "matches this
  row and this choice" or "does not".
- Turning sharing on or off: like any change to a key, it ends that key's windows (rule 10). Which keys are shared is fixed in the model.
- The push, the program that talks to the phone, and Tailscale. The model lets them lose, delay, repeat and invent messages.
- What the phone shows: that it checks the server itself, and offers no time where only Once is allowed. keygate refuses such a time in any case.
- **What locked hides.** That the window shows no keys or settings while the vault is locked gets ordinary tests. `ssh` can always list the public
  keys. The commands in a terminal, such as `keygate import`, work on a locked vault too: each takes its own Hello touch and signs nothing.
- The notifications, such as "Unlock Keygate on the PC" while a request waits for the vault.
- A request that arrives during one step of the clock is treated as arriving at that step.
- Malware inside an approved session.

## Running it
`bash scripts/verify-formal.sh` (Java 21 and Node). It checks all rules over every state, that the model really reaches
the cases that matter (by approval, by window, by a shared key's window opened by another session, by window while the screen is locked, two rows with one touch, a click with two keys, a waiting
row let through by a window, a login with one key while the other is removed, an approval from the phone with the screen locked, with it
unlocked, and while a click on the PC waits for Hello, a window opened from the phone while the screen is locked, a row that waits for the vault
and is approved after it was unlocked), and that 57 deliberate bugs are each caught by the rule that should catch them.
