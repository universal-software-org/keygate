// -*- mode: Bluespec; -*-
// The approval rules of keygate: which login requests get a signature, and when an approval window opens, is used and ends.
// The plain-English contract is SPEC.md. Hello, encryption and the parsing of SSH messages are outside this model.
module keygate {
  // Two keys, each pinned to its own server.
  pure val KEYS = Set("w", "r")
  pure val SERVERS = Set("hw", "hr")
  pure def pin(k) = if (k == "w") "hw" else "hr"
  // Key "w" is shared: its windows cover every session. Key "r" is not: only the session that asked.
  pure def shared(k) = k == "w"
  // The times the user can pick for a window. 0 = Once: no window.
  pure val TIMES = Set(0, 1, 2)
  // Single-use proofs, signed by a session's private key. 0 = no valid proof.
  pure val PROOFS = Set(0, 1, 2, 3)
  pure def signer(p) = if (p == 0) "none" else if (p == 3) "s2" else "s1"
  // How long a row waits for an answer (100 seconds in the app).
  pure val ROW_TIME = 2
  // The times the user can pick for the vault, counted from its Hello touch (1, 4, 8 and 20 hours in the app).
  pure val VAULT_TIMES = Set(1, 2)
  pure val MAX_TIME = 3
  // Requests in one run. Runs that start with a phone have far more cases to go through, so they have one request less. Runs without
  // a phone start with the vault unlocked, and do not unlock it again. These are limits of the search, not rules.
  pure val MAX_REQUESTS = 3
  pure val MAX_REQUESTS_PHONE = 2

  // login: false for a forwarded connection or data that is not an SSH login.
  type Req = { id: int, s: str, k: str, h: str, login: bool }
  // One request that waits for an answer. pc, phone: where it can be answered now: on the PC's screen, on the phone, or on both.
  // until is what keygate goes by; shown is when it really appeared, and only the rules read it. said is the choice the paired phone's approval key really signed
  // for this request (a time, 0 for Once, -1 for nothing yet). keygate only learns whether a message that claims a choice matches it.
  type Row = { r: Req, until: int, shown: int, pc: bool, phone: bool, said: int }
  type Window = { s: str, k: str, h: str, until: int }
  type Grant = { s: str, k: str, h: str, at: int, time: int }

  // --- what keygate keeps ---
  var now: int              // clock that counts sleep and ignores changes to the system time
  var locked: bool
  var endOnLock: bool       // the setting: does locking the screen end windows?
  var known: Set[str]       // the keys it has now; a removed key can come back
  var usedProofs: Set[int]
  var queue: Set[Req]
  var rows: Set[Row]        // the requests on screen, waiting for an answer
  var picked: Set[int]      // the rows of the last click that still wait for their Hello touch
  var pickedTime: int       // the time of that click: 0 for Once and "Approve ticked"
  var windows: Set[Window]
  // until: when the vault locks (0 while it is locked). keys: those it offers to the phone. paired: whether there is a phone.
  var vault: { paired: bool, until: int, keys: Set[str] }

  // --- what really happened: written by the user's actions, never read by keygate's decisions ---
  var arrived: int
  var proofUses: int -> int // how often each proof made a request count as its session
  var grants: Set[Grant]    // "window" choices the user made and has not ended
  var chosen: Set[Req]      // the requests the user saw and chose in the last click, and has not taken back since
  var removed: Set[str]     // keys the user removed and has not put back
  var choseTime: int        // the time the user picked in that click
  // touch: when the user last unlocked the vault with Hello (-1: not since it last locked). time: what the user picked then.
  // stale: keys changed since then. gone: the user removed the phone.
  var real: { touch: int, time: int, stale: Set[str], gone: bool }
  // The signatures given in this step ("none" = none), the key Hello was passed for, and what the user had chosen until then.
  // managed: the key that was changed, removed or put back in this step ("none" = none).
  var last: { how: str, signed: Set[Row], k: str, chosen: Set[Req], choseTime: int, opened: bool, managed: str }

  pure val NOSIG = { how: "none", signed: Set(), k: "none", chosen: Set(), choseTime: 0, opened: false, managed: "none" }

  def trusted(r) = r.s != "none" and r.h == pin(r.k)
  // Whether the phone can be asked about key k at time t.
  def usable(k, t) = vault.paired and vault.keys.contains(k) and t < vault.until
  val isOpen = now < vault.until
  def covered(r) = isOpen and trusted(r) and windows.exists(w => (w.s == r.s or shared(r.k)) and w.k == r.k and w.h == r.h and now < w.until)

  // The time of a click is forgotten with the last request in it.
  pure def ofClick(left, time) = if (left == 0) 0 else time

  val withPhone = vault.paired or real.gone

  action init = all {
    now' = 0,
    locked' = false,
    known' = KEYS,
    removed' = Set(),
    usedProofs' = Set(),
    queue' = Set(),
    rows' = Set(),
    picked' = Set(), pickedTime' = 0, chosen' = Set(), choseTime' = 0,
    windows' = Set(),
    arrived' = 0,
    proofUses' = PROOFS.mapBy(_ => 0),
    grants' = Set(),
    nondet phone = Set(true, false).oneOf()
    nondet setting = Set(true, false).oneOf()
    all {
      endOnLock' = setting,
      vault' = { paired: phone, until: if (phone) 0 else 2, keys: if (phone) Set() else KEYS },
      real' = { touch: if (phone) -1 else 0, time: if (phone) 0 else 2, stale: Set(), gone: false },
    },
    last' = NOSIG,
  }

  // A signing request comes in over the pipe. A used proof counts as no proof.
  action arrive(k, h, p, login) = {
    val s = if (usedProofs.contains(p)) "none" else signer(p)
    val r: Req = { id: arrived + 1, s: s, k: k, h: h, login: login }
    all {
      arrived < (if (withPhone) MAX_REQUESTS_PHONE else MAX_REQUESTS),
      vault' = vault, real' = real,
      arrived' = arrived + 1,
      usedProofs' = if (p == 0) usedProofs else usedProofs.union(Set(p)),
      proofUses' = if (s != "none") proofUses.set(p, proofUses.get(p) + 1) else proofUses,
      queue' = if (login and known.contains(k)) queue.union(Set(r)) else queue,
      now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, windows' = windows, grants' = grants,
      rows' = rows, picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime,
      last' = NOSIG,
    }
  }

  // Take a request from the queue: sign it if a window covers it. Otherwise it waits on the PC unless the screen is locked, and at the
  // same time on the phone if the vault offers it the key. While the vault is locked it waits on the PC for the vault to be
  // unlocked. If it can be shown nowhere, it is refused.
  action serve(r) = all {
    queue' = queue.exclude(Set(r)),
    rows' = if (covered(r) or (locked and not(usable(r.k, now)))) rows
      else rows.union(Set({ r: r, until: now + ROW_TIME, shown: now, pc: not(locked), phone: usable(r.k, now), said: -1 })),
    last' = if (covered(r)) { ...NOSIG, how: "window", signed: Set({ r: r, until: now, shown: now, pc: false, phone: false, said: -1 }) } else NOSIG,
    picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime,
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, windows' = windows,
    vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses, grants' = grants,
  }

  // A window that was opened from another row also covers this one.
  action serveRow(w) = all {
    covered(w.r),
    rows' = rows.exclude(Set(w)),
    picked' = picked.exclude(Set(w.r.id)),
    chosen' = chosen.exclude(Set(w.r)),
    last' = { ...NOSIG, how: "window", signed: Set(w) },
    pickedTime' = ofClick(picked.exclude(Set(w.r.id)).size(), pickedTime), choseTime' = ofClick(chosen.exclude(Set(w.r)).size(), choseTime),
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue, windows' = windows,
    vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses, grants' = grants,
  }

  // The user clicks Once on a row or "Approve ticked" (time = 0), or a time on one row. Nothing is
  // signed yet. While a click waits for Hello, no other one counts. Not while the vault is locked: unlocking it comes first.
  action click(ws, time) = all {
    picked == Set(),
    not(locked),
    isOpen,
    ws != Set(),
    ws.forall(w => w.pc),
    time != 0 implies (ws.size() == 1 and ws.forall(w => trusted(w.r))),
    picked' = ws.map(w => w.r.id),
    pickedTime' = time,
    chosen' = ws.map(w => w.r),
    choseTime' = time,
    last' = NOSIG,
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue, rows' = rows,
    windows' = windows, vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses, grants' = grants,
  }

  // The user passes Hello for key k: the picked rows of that key are signed.
  action helloPassed(k) = {
    val done = rows.filter(w => picked.contains(w.r.id) and w.r.k == k)
    val opens = if (pickedTime != 0) done.map(w => { s: w.r.s, k: w.r.k, h: w.r.h, until: now + pickedTime }) else Set()
    val granted = if (choseTime != 0) chosen.filter(r => r.k == k).map(r => { s: r.s, k: r.k, h: r.h, at: now, time: choseTime }) else Set()
    all {
      done != Set(),
      rows' = rows.exclude(done),
      picked' = picked.exclude(done.map(w => w.r.id)),
      last' = { how: "approved", signed: done, k: k, chosen: chosen, choseTime: choseTime, opened: opens != Set(), managed: "none" },
      windows' = windows.filter(w => not(opens.exists(o => o.s == w.s and o.k == w.k and o.h == w.h))).union(opens),
      grants' = grants.union(granted),
      chosen' = chosen.filter(r => r.k != k),
      pickedTime' = ofClick(picked.exclude(done.map(w => w.r.id)).size(), pickedTime), choseTime' = ofClick(chosen.filter(r => r.k != k).size(), choseTime),
      now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
      vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses,
    }
  }

  // The user cancels Hello for key k, or it fails: that key's picked rows are refused, and the rest of the click is off.
  action helloCancelled(k) = {
    val refused = rows.filter(w => picked.contains(w.r.id) and w.r.k == k)
    all {
      refused != Set(),
      rows' = rows.exclude(refused),
      picked' = Set(),
      chosen' = Set(),
      last' = NOSIG,
      pickedTime' = 0, choseTime' = 0,
      now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue, windows' = windows,
      vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses, grants' = grants,
    }
  }

  // Deny on a row, on the PC or on the phone, "Deny all", closing the window, or the client went away. It also counts while Hello is open.
  action deny(ws) = all {
    ws != Set(),
    rows' = rows.exclude(ws),
    picked' = picked.exclude(ws.map(w => w.r.id)),
    chosen' = chosen.exclude(ws.map(w => w.r)),
    last' = NOSIG,
    pickedTime' = ofClick(picked.exclude(ws.map(w => w.r.id)).size(), pickedTime), choseTime' = ofClick(chosen.exclude(ws.map(w => w.r)).size(), choseTime),
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue, windows' = windows,
    vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses, grants' = grants,
  }

  // With the vault unlocked, the user changes ("change"), removes ("remove") or puts back ("restore") key k and passes Hello for that. It is not a click
  // on rows: everything that waits for this key, also on the phone, is refused, its windows end, and the vault no longer offers it to the
  // phone. Not while a click waits for Hello.
  action manage(k, what) = {
    val after = if (what == "remove") known.exclude(Set(k)) else known.union(Set(k))
    all {
      picked == Set(),
      not(locked),
      isOpen,
      (what == "restore") == not(known.contains(k)),
      known' = after,
      removed' = if (what == "remove") removed.union(Set(k)) else removed.exclude(Set(k)),
      rows' = rows.filter(w => w.r.k != k),
      queue' = queue.filter(r => r.k != k),
      windows' = windows.filter(w => w.k != k),
      grants' = grants.filter(g => g.k != k),
      vault' = { ...vault, keys: vault.keys.exclude(Set(k)) },
      real' = { ...real, stale: if (real.touch >= 0) real.stale.union(Set(k)) else Set() },
      last' = { ...NOSIG, managed: k },
      picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime,
      now' = now, locked' = locked, endOnLock' = endOnLock, usedProofs' = usedProofs, arrived' = arrived, proofUses' = proofUses,
    }
  }

  // Time passes: windows and rows end, and the vault locks when its time is up. That ends every window and takes back a click that
  // waits for Hello; what waits stays on the PC for the vault to be unlocked, and is refused if the screen is locked.
  action tick = {
    val stays = now + 1 < vault.until
    val still = rows.filter(w => now + 1 < w.until)
    val waiting = if (stays) picked.filter(i => still.exists(w => w.r.id == i)) else Set()
    // The user's choice of a request ends with the time it was shown for.
    val meant = if (stays) chosen.filter(r => rows.exists(w => w.r == r and now + 1 < w.shown + ROW_TIME)) else Set()
    all {
      now < MAX_TIME,
      now' = now + 1,
      windows' = if (stays) windows.filter(w => now + 1 < w.until) else Set(),
      grants' = if (stays) grants.filter(g => now + 1 < g.at + g.time) else Set(),
      // A row without an answer in time is refused, also if it was picked and Hello is still open.
      rows' = if (stays) still else still.filter(w => w.pc).map(w => { ...w, phone: false }),
      vault' = if (stays) vault else { ...vault, until: 0, keys: Set() },
      real' = if (now + 1 < real.touch + real.time) real else { ...real, touch: -1, time: 0, stale: Set() },
      picked' = waiting, chosen' = meant,
      last' = NOSIG,
      pickedTime' = ofClick(waiting.size(), pickedTime), choseTime' = ofClick(meant.size(), choseTime),
      locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
      arrived' = arrived, proofUses' = proofUses,
    }
  }

  // The screen locks or the PC sleeps: what waits goes on only on the phone, and is refused if it is not there; windows end if the
  // setting says so. The vault stays as it is.
  action lock = all {
    not(locked),
    locked' = true,
    rows' = rows.filter(w => w.phone).map(w => { ...w, pc: false }),
    picked' = Set(),
    chosen' = Set(),
    pickedTime' = 0, choseTime' = 0,
    windows' = if (endOnLock) Set() else windows,
    grants' = if (endOnLock) Set() else grants,
    last' = NOSIG,
    now' = now, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue, vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses,
  }

  // The screen is unlocked: what waits on the phone now waits on the PC as well, for the time it has left.
  action unlock = all {
    locked,
    locked' = false,
    rows' = rows.map(w => { ...w, pc: true }),
    vault' = vault,
    last' = NOSIG,
    now' = now, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
    picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime,
    windows' = windows,
    real' = real, arrived' = arrived, proofUses' = proofUses, grants' = grants,
  }

  // "End all" in the tray.
  action endAll = all {
    windows != Set(),
    windows' = Set(),
    grants' = Set(),
    last' = NOSIG,
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue, rows' = rows,
    picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime,
    vault' = vault, real' = real,
    arrived' = arrived, proofUses' = proofUses,
  }

  // The user clicks Unlock, or Refresh while it is unlocked, picks a time and passes Hello for the vault. It signs nothing and ends
  // no window. What waits is now on the phone too.
  action vaultUnlock(time) = all {
    withPhone,
    picked == Set(),
    not(locked),
    vault' = { ...vault, until: now + time, keys: known },
    real' = { ...real, touch: now, time: time, stale: Set() },
    rows' = rows.map(w => { ...w, phone: vault.paired }),
    last' = NOSIG,
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
    picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime, windows' = windows,
    arrived' = arrived, proofUses' = proofUses, grants' = grants,
  }

  // "Lock now", or keygate quits: as when the vault's time is up.
  action vaultLock = all {
    vault.until > 0,
    vault' = { ...vault, until: 0, keys: Set() },
    real' = { ...real, touch: -1, time: 0, stale: Set() },
    rows' = rows.filter(w => w.pc).map(w => { ...w, phone: false }),
    windows' = Set(),
    grants' = Set(),
    picked' = Set(),
    chosen' = Set(),
    last' = NOSIG,
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
    pickedTime' = 0, choseTime' = 0,
    arrived' = arrived, proofUses' = proofUses,
  }

  // The user removes the phone and passes Hello, also while the vault is locked: nothing waits on the phone any more and every
  // window ends. The vault stays as it is.
  action unpair = all {
    picked == Set(),
    not(locked),
    vault.paired,
    vault' = { ...vault, paired: false },
    real' = { ...real, gone: true },
    rows' = rows.map(w => { ...w, phone: false }),
    windows' = Set(),
    grants' = Set(),
    last' = NOSIG,
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
    picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime,
    arrived' = arrived, proofUses' = proofUses,
  }

  // On the phone, the user picks Once (0) or a time for one request and gives a fingerprint. Any time, also where the app should
  // offer Once only: keygate does not rely on the app for that.
  action phoneSays(w, time) = all {
    w.phone,
    w.said == -1,
    rows' = rows.exclude(Set(w)).union(Set({ ...w, said: time })),
    last' = NOSIG,
    now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
    picked' = picked, pickedTime' = pickedTime, chosen' = chosen, choseTime' = choseTime, windows' = windows,
    arrived' = arrived, proofUses' = proofUses, grants' = grants, vault' = vault, real' = real,
  }

  // A message says that the phone approved row w with this time. Anyone can send one, at any moment and more than once; keygate
  // goes by the signature. If the PC is asking for Hello for this row, the phone's answer counts and the row leaves that click. A choice that is not allowed for this row is not signed at all, rather than turned into another one.
  action phoneMessage(w, time) = {
    val valid = w.said == time
    val windowAllowed = trusted(w.r) and not(locked and endOnLock)
    val open: Window = { s: w.r.s, k: w.r.k, h: w.r.h, until: now + time }
    all {
      w.phone,
      valid,
      usable(w.r.k, now),
      time != 0 implies windowAllowed,
      rows' = rows.exclude(Set(w)),
      windows' = if (time != 0) windows.filter(v => not(v.s == open.s and v.k == open.k and v.h == open.h)).union(Set(open)) else windows,
      grants' = if (w.said > 0) grants.union(Set({ s: w.r.s, k: w.r.k, h: w.r.h, at: now, time: w.said })) else grants,
      last' = { how: "phone", signed: Set(w), k: w.r.k, chosen: if (w.said == time) Set(w.r) else Set(), choseTime: w.said,
        opened: time != 0, managed: "none" },
      now' = now, locked' = locked, endOnLock' = endOnLock, known' = known, removed' = removed, usedProofs' = usedProofs, queue' = queue,
      picked' = picked.exclude(Set(w.r.id)), chosen' = chosen.exclude(Set(w.r)), pickedTime' = ofClick(picked.exclude(Set(w.r.id)).size(), pickedTime), choseTime' = ofClick(chosen.exclude(Set(w.r)).size(), choseTime),
      arrived' = arrived, proofUses' = proofUses, vault' = vault, real' = real,
    }
  }

  action step = any {
    {
      nondet k = KEYS.oneOf()
      nondet h = SERVERS.oneOf()
      nondet p = PROOFS.oneOf()
      nondet login = Set(true, false).oneOf()
      arrive(k, h, p, login)
    },
    all { queue != Set(), { nondet r = queue.oneOf() serve(r) } },
    all { rows != Set(), { nondet w = rows.oneOf() serveRow(w) } },
    {
      nondet ws = rows.powerset().oneOf()
      nondet time = TIMES.oneOf()
      click(ws, time)
    },
    { nondet k = KEYS.oneOf() helloPassed(k) },
    { nondet k = KEYS.oneOf() helloCancelled(k) },
    { nondet ws = rows.powerset().oneOf() deny(ws) },
    {
      nondet k = KEYS.oneOf()
      nondet what = Set("change", "remove", "restore").oneOf()
      manage(k, what)
    },
    tick, lock, unlock, endAll,
    { nondet time = VAULT_TIMES.oneOf() vaultUnlock(time) },
    vaultLock, unpair,
    all { rows != Set(), { nondet w = rows.oneOf() nondet time = TIMES.oneOf() phoneSays(w, time) } },
    all { rows != Set(), { nondet w = rows.oneOf() nondet time = TIMES.oneOf() phoneMessage(w, time) } },
  }

  // 1. An approval signs only requests that were shown where the user approved them, and that the user chose there and has not taken
  //    back: on the PC in that click, with the key Hello was passed for; on the phone one request, with the choice its approval key signed.
  //    Whatever is signed is gone, so nothing is signed twice.
  val signedAsShown = and {
    last.how == "approved" implies last.signed.forall(w => w.pc and last.chosen.contains(w.r) and w.r.k == last.k),
    last.how == "phone" implies and {
      last.signed.size() == 1,
      last.signed.forall(w => w.phone and last.chosen.contains(w.r)),
    },
    last.signed != Set() implies Set("approved", "phone", "window").contains(last.how),
    last.signed.forall(w => not(queue.exists(r => r.id == w.r.id)) and not(rows.exists(v => v.r.id == w.r.id))),
  }
  // 2. A signature without a click needs a window the user opened for exactly that key and server, and that session unless the
  //    key is shared, still within the time picked for it, and not ended by End all, by the vault locking or by the lock setting.
  val windowBacked = last.how == "window" implies last.signed.forall(w =>
    grants.exists(g => (g.s == w.r.s or shared(w.r.k)) and g.k == w.r.k and g.h == w.r.h and now < g.at + g.time))
  // 3. No window lasts longer than the time the user picked for it, counted from the approval; using it never extends it.
  val windowBounded = windows.forall(w =>
    grants.exists(g => g.s == w.s and g.k == w.k and g.h == w.h and w.until <= g.at + g.time))
  // 4. A request without a valid proof, or for a server the key is not pinned to, never opens or uses a window.
  val windowTrusted = and {
    windows.forall(w => w.s != "none" and w.h == pin(w.k)),
    last.how == "window" implies last.signed.forall(w => trusted(w.r)),
  }
  // 5. Forwarded connections and data that is not a login are never signed.
  val loginsOnly = last.signed.forall(w => w.r.login)
  // 6. A proof counts at most once.
  val proofOnce = PROOFS.forall(p => proofUses.get(p) <= 1)
  // 7. While the screen is locked, nothing is approved on the PC, no row can be answered there and no click is pending; and if the setting
  //    ends windows at the lock, there are none, also not from the phone.
  val noApprovalLocked = locked implies and {
    last.how != "approved",
    rows.forall(w => not(w.pc)),
    picked == Set(),
    endOnLock implies windows == Set(),
  }
  // 8. Only a time picked on a row opens a window, and only for that row. "Approve ticked" and Once never do.
  val batchOnceOnly = last.opened implies (last.choseTime != 0 and last.signed.size() == 1)
  // 9. A row is never signed after its time ran out, however late Hello finishes.
  val nothingLate = last.signed.forall(w => now < w.shown + ROW_TIME)
  // 10. A removed key never signs. Changing, removing or putting back a key signs nothing, refuses what waits for that key and
  //     ends its windows.
  val managedKeys = and {
    last.signed.forall(w => not(removed.contains(w.r.k))),
    windows.forall(w => not(removed.contains(w.k))),
    last.managed != "none" implies and {
      last.signed == Set(),
      not(rows.exists(w => w.r.k == last.managed)),
      not(queue.exists(r => r.k == last.managed)),
      not(windows.exists(w => w.k == last.managed)),
      not(vault.keys.contains(last.managed)),
    },
  }
  // 11. Nothing at all is signed unless the user unlocked the vault with Hello and the time picked then is not over: no approval on the
  //     PC or the phone and no window. The phone's approval also needs a key that was not changed since that touch.
  val vaultBacked = and {
    last.signed != Set() implies (real.touch >= 0 and now < real.touch + real.time),
    last.how == "phone" implies not(real.stale.contains(last.k)),
  }
  // 12. The vault locks no later than the time picked at its last Hello touch. While it is locked there is no window, no click is
  //     pending and nothing can be answered on the phone.
  val vaultBounded = and {
    vault.until > 0 implies (real.touch >= 0 and vault.until <= real.touch + real.time),
    vault.until == 0 implies and {
      vault.keys == Set(),
      windows == Set(),
      picked == Set(),
      rows.forall(w => not(w.phone)),
    },
  }
  // 13. A removed phone approves nothing, and nothing waits on it.
  val pairedOnly = real.gone implies (last.how != "phone" and rows.forall(w => not(w.phone)))
  // 14. A request can be answered somewhere for as long as it waits: none is left waiting out of sight.
  val rowsVisible = rows.forall(w => w.pc or w.phone)

  val safety = and { signedAsShown, windowBacked, windowBounded, windowTrusted, loginsOnly, proofOnce, noApprovalLocked,
    batchOnceOnly, nothingLate, managedKeys, vaultBacked, vaultBounded, pairedOnly, rowsVisible }

  // Expected to be VIOLATED: they show that the model really reaches these cases.
  val neverApproved = last.how != "approved"
  val neverWindow = last.how != "window"
  val neverWindowLocked = not(locked and last.how == "window")
  val neverSeveral = last.signed.size() < 2                                                   // one touch signs two rows
  val neverSecondKey = not(last.how == "approved" and picked != Set())                        // a click with two keys
  val neverSignedAfterManaging = not(last.how == "approved" and removed != Set())             // the other key still works
  val neverPhoneLocked = not(last.how == "phone" and locked)
  val neverPhoneAtPc = not(last.how == "phone" and not(locked))
  val neverPhoneDuringHello = not(last.how == "phone" and last.signed.exists(w => w.pc) and picked != Set())   // while a click waits for its touch
  val neverWaitsForUnlock = not(vault.until == 0 and rows != Set())
  val neverUnlockedInTime = not(last.how == "approved" and last.signed.exists(w => w.shown < real.touch))      // it waited for the vault
  val neverPhoneWindow = not(last.how == "phone" and last.opened and locked)
  val neverSharedUse = not(last.how == "window" and last.signed.exists(w =>                   // a window opened by another session
    not(grants.exists(g => g.s == w.r.s and g.k == w.r.k and g.h == w.r.h))))
  val neverRowByWindow = not(last.how == "window" and last.signed.exists(w => w.until > now)) // a waiting row let through
}
