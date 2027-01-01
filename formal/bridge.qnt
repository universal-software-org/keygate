// -*- mode: Bluespec; -*-
// DRAFT: not yet reviewed, not locked. What keygate-bridge keeps about pairing, waiting requests and the unlock, and what
// keygate's messages and the phone do to it (crates/keygate-bridge: state.rs, and pair() and answer() in serve.rs).
// The plain-English contract is BRIDGE_SPEC.md. TLS, signatures, files and the push route are outside this model.
module bridge {
  // The model is searched in parts, each with the actions that can matter to its rules. A run stays in one part.
  pure val PARTS = Set("pairing", "requests", "vault", "warm")

  pure val PHONES = Set("A", "B")
  pure val CONNS = Set(1, 2)       // connections of the phone that can be waiting for keygate at once
  pure val SECRETS = 2             // pairings in one run
  pure val ADDRESSES = Set(0, 1, 2) // what the network watch can find: 0 = nothing usable
  pure val ASKS = 2                // requests in one run
  pure val ROOM = 1                // requests kept at once (REMEMBERED, 64 in the bridge)
  pure val HISTORY = 1             // ends of closed requests kept (REMEMBERED)
  pure val PAIR_TIME = 2
  pure val ASK_TIME = 2
  pure val ANSWER_TIME = 1
  pure val UNLOCK_TIME = 2
  pure val VAULT_TIME = 2
  pure val REFUSAL_GAP = 2
  pure val MAX_NOW = 3

  type Request = { id: int, until: int, rejected: int, byPhone: bool }
  type Waiter = { id: int, before: int, until: int }
  // What happened in this step, for the rules that are about a moment.
  type Event = { kind: str, id: int, who: str, address: int, outcome: str, push: str, before: int }

  pure val NOTHING = { kind: "none", id: 0, who: "none", address: 0, outcome: "none", push: "none", before: -1 }
  pure val NO_WAITER = { id: 0, before: 0, until: 0 }

  var part: str

  // --- what the bridge keeps ---
  var now: int
  var phone: str                   // the paired phone, "none" without one
  var pairing: { secret: int, until: int, used: bool, frozen: int } // secret 0: no pairing is open
  var address: int                 // the address last told for the QR code
  var candidate: { who: str, state: str }
  var requests: Set[Request]
  var closed: List[{ id: int, signed: bool }]
  var waiters: int -> Waiter       // answer() calls that wait for keygate, by connection
  var vault: int                   // when the open vault closes, as the bridge says it; 0 = locked
  var warmUntil: int               // when warm unlock ends, as keygate last said; 0 = disarmed
  var warmEpoch: int               // current warm unlock epoch; 0 = none
  var unlock: int                  // until when a request waits at the PC for the unlock; 0 = none
  var refusedAt: int               // the last push about a refusal; -1 = none yet

  // --- what really happened: never read by the bridge's decisions ---
  var secrets: int                 // pairings keygate has opened
  var shown: int -> int            // by secret: the first usable address, the one in the QR code. 0 = no code shown
  var used: int -> int             // by secret: how many pair messages it was taken for
  var user: int -> str             // by secret: the phone it was taken from
  var named: Set[str]              // phones keygate has named as paired since the pairing opened
  var asked: int                   // requests keygate has asked about
  var askedUntil: int -> int
  var open: Set[int]               // requests keygate has not closed
  var verdict: int -> str          // what keygate said became of each: "none", "signed", "unsigned"
  var notTaken: Set[int]           // requests for which an answer did not reach keygate or was not taken
  var ended: Set[int]              // requests closed, or dropped with the phone
  var told: int                    // until when the vault is open, as keygate last said
  var toldWarm: int                // until when warm unlock is armed, as keygate last said
  var unlockFor: str               // the phone that was paired when the unlock wait began
  var last: Event

  pure val IDS = 1.to(ASKS)
  pure val GENS = 1.to(SECRETS)

  // What the authenticated "state" reply offers the phone.
  def offered = if (phone == "none") Set() else requests.filter(r => now < r.until)
  def offeredWarm = if (phone == "none" or now >= warmUntil) 0 else warmEpoch

  action init = all {
    nondet p = PARTS.oneOf()
    all {
      part' = p,
      phone' = if (p == "pairing") "none" else "A",
    },
    now' = 0,
    pairing' = { secret: 0, until: 0, used: false, frozen: 0 },
    address' = 0,
    candidate' = { who: "none", state: "none" },
    requests' = Set(),
    closed' = [],
    waiters' = CONNS.mapBy(_ => NO_WAITER),
    vault' = 0,
    warmUntil' = 0,
    warmEpoch' = 0,
    unlock' = 0,
    refusedAt' = -1,
    secrets' = 0,
    shown' = GENS.mapBy(_ => 0),
    used' = GENS.mapBy(_ => 0),
    user' = GENS.mapBy(_ => "none"),
    named' = Set(),
    asked' = 0,
    askedUntil' = IDS.mapBy(_ => 0),
    open' = Set(),
    verdict' = IDS.mapBy(_ => "none"),
    notTaken' = Set(),
    ended' = Set(),
    told' = 0,
    toldWarm' = 0,
    unlockFor' = "none",
    last' = NOTHING,
  }

  // --- pairing ---

  // keygate opens a pairing with a new secret. It does that only without a phone.
  action startPairing = all {
    phone == "none",
    secrets < SECRETS,
    secrets' = secrets + 1,
    pairing' = { secret: secrets + 1, until: now + PAIR_TIME, used: false, frozen: 0 },
    candidate' = { who: "none", state: "none" },
    named' = Set(),
    last' = NOTHING,
    part' = part, now' = now, phone' = phone, address' = address, requests' = requests, closed' = closed, waiters' = waiters,
    vault' = vault, unlock' = unlock, refusedAt' = refusedAt, shown' = shown, used' = used, user' = user, asked' = asked,
    askedUntil' = askedUntil, open' = open, verdict' = verdict, notTaken' = notTaken, ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm,
    unlockFor' = unlockFor,
  }

  // The watch thread finds how the phone can reach the PC, which also changes under it (DHCP, a network gone).
  action network(a) = all {
    pairing.secret != 0,
    address' = a,
    pairing' = { ...pairing, frozen: if (pairing.frozen == 0) a else pairing.frozen },
    shown' = if (shown.get(pairing.secret) == 0) shown.set(pairing.secret, a) else shown,
    last' = NOTHING,
    part' = part, now' = now, phone' = phone, candidate' = candidate, requests' = requests, closed' = closed,
    waiters' = waiters, vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, used' = used,
    user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict,
    notTaken' = notTaken, ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
  }

  // A phone that read the QR code with secret g sends "pair", at any time after.
  action pair(who, g) = {
    val ok = pairing.secret == g and not(pairing.used) and now < pairing.until
    val sent = if (pairing.frozen != 0) pairing.frozen else address
    all {
      shown.get(g) != 0,
      pairing' = if (ok) { ...pairing, used: true } else pairing,
      candidate' = if (ok) { who: who, state: "waiting" } else candidate,
      used' = if (ok) used.set(g, used.get(g) + 1) else used,
      user' = if (ok) user.set(g, who) else user,
      last' = { ...NOTHING, kind: if (ok) "paired" else "pairDenied", id: g, who: who, address: sent },
      part' = part, now' = now, phone' = phone, address' = address, requests' = requests, closed' = closed, waiters' = waiters,
      vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, shown' = shown, named' = named,
      asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict, notTaken' = notTaken, ended' = ended,
      told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
    }
  }

  action endPairing = all {
    pairing.secret != 0,
    pairing' = { secret: 0, until: 0, used: false, frozen: 0 },
    candidate' = if (candidate.state == "waiting") { ...candidate, state: "refused" } else candidate,
    last' = NOTHING,
    part' = part, now' = now, phone' = phone, address' = address, requests' = requests, closed' = closed, waiters' = waiters,
    vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, shown' = shown, used' = used, user' = user,
    named' = named, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict, notTaken' = notTaken,
    ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
  }

  // --- the paired phone, as keygate names it ---

  // Phone(Some): the user confirmed a pairing. Any phone may be named here, not only the candidate.
  action namePhone(who) = all {
    phone == "none",
    phone' = who,
    unlock' = 0,
    candidate' = if (candidate.who == who) { ...candidate, state: "confirmed" } else candidate,
    named' = named.union(Set(who)),
    last' = NOTHING,
    part' = part, now' = now, pairing' = pairing, address' = address, requests' = requests, closed' = closed,
    waiters' = waiters, vault' = vault, refusedAt' = refusedAt, secrets' = secrets, shown' = shown, used' = used,
    user' = user, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict, notTaken' = notTaken,
    ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
  }

  // Phone(None): the user removed the phone.
  action removePhone = all {
    phone != "none",
    phone' = "none",
    candidate' = { who: "none", state: "none" },
    requests' = Set(),
    ended' = ended.union(requests.map(r => r.id)),
    unlock' = 0,
    last' = { ...NOTHING, kind: "removed", id: requests.size() },
    part' = part, now' = now, pairing' = pairing, address' = address, closed' = closed, waiters' = waiters, vault' = vault,
    refusedAt' = refusedAt, secrets' = secrets, shown' = shown, used' = used, user' = user, named' = named, asked' = asked,
    askedUntil' = askedUntil, open' = open, verdict' = verdict, notTaken' = notTaken, told' = told, warmUntil' = 0, warmEpoch' = 0, toldWarm' = 0, unlockFor' = unlockFor,
  }

  // --- requests ---

  // Ask. Every request has an id of its own; without a paired phone the bridge drops it.
  action ask = {
    val id = asked + 1
    val room = requests.size() < ROOM
    val taken = phone != "none" and room
    all {
      asked < ASKS,
      asked' = id,
      askedUntil' = askedUntil.set(id, now + ASK_TIME),
      open' = if (taken) open.union(Set(id)) else open,
      requests' = if (taken) requests.union(Set({ id: id, until: now + ASK_TIME, rejected: 0, byPhone: false })) else requests,
      last' = { ...NOTHING, kind: "ask", id: id, push: if (taken) "ring" else "none" },
      part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
      closed' = closed, waiters' = waiters, vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets,
      shown' = shown, used' = used, user' = user, named' = named, verdict' = verdict, notTaken' = notTaken, ended' = ended,
      told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
    }
  }

  // Closed: keygate ended the request, by any answer or by withdrawing it.
  action close(id, signed) = {
    val waiting = requests.filter(r => r.id == id)
    val grown = if (waiting == Set()) closed else closed.append({ id: id, signed: signed })
    all {
      open.contains(id),
      open' = open.exclude(Set(id)),
      verdict' = verdict.set(id, if (signed) "signed" else "unsigned"),
      requests' = requests.exclude(waiting),
      closed' = if (grown.length() > HISTORY) grown.slice(1, grown.length()) else grown,
      ended' = ended.union(Set(id)),
      last' = { ...NOTHING, kind: if (waiting == Set()) "none" else "closed", id: id,
                push: if (waiting.exists(r => not(r.byPhone))) "quiet" else "none" },
      part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
      waiters' = waiters, vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, shown' = shown,
      used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, notTaken' = notTaken,
      told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
    }
  }

  action notAccepted(id) = all {
    open.contains(id),
    requests' = requests.map(r => if (r.id == id) { ...r, rejected: r.rejected + 1, byPhone: false } else r),
    notTaken' = notTaken.union(Set(id)),
    // Twice is enough to tell one answer's refusal from the next.
    requests.forall(r => r.id == id implies r.rejected < 2),
    last' = NOTHING,
    part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate, closed' = closed,
    waiters' = waiters, vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, shown' = shown,
    used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict,
    ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
  }

  // "approve" or "deny" from a phone that authenticated while it was paired. writes: whether the message reached keygate.
  action answer(who, c, id, writes) = {
    val found = requests.filter(r => r.id == id)
    all {
      phone == who,
      found != Set(),
      waiters.get(c).id == 0,
      requests' = requests.map(r => if (r.id == id) { ...r, byPhone: writes } else r),
      waiters' = if (writes)
          waiters.set(c, { id: id, before: found.fold(0, (_, r) => r.rejected), until: now + ANSWER_TIME })
        else waiters,
      notTaken' = if (writes) notTaken else notTaken.union(Set(id)),
      last' = { ...NOTHING, kind: if (writes) "forwarded" else "answered", id: id, who: who,
                outcome: if (writes) "none" else "notAccepted" },
      part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
      closed' = closed, vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, shown' = shown,
      used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict,
      ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
    }
  }

  // answer() wakes: keygate refused the answer, or ended the request, or said nothing in time.
  action wake(c) = {
    val w = waiters.get(c)
    val found = requests.filter(r => r.id == w.id)
    val refusedAnswer = found.exists(r => r.rejected != w.before)
    val late = found != Set() and not(refusedAnswer) and now >= w.until
    val ends = closed.select(e => e.id == w.id)
    val outcome = if (refusedAnswer) "notAccepted"
      else if (late) "noAnswer"
      else if (ends.length() == 0) "gone"
      else if (ends[ends.length() - 1].signed) "signed"
      else "refused"
    all {
      w.id != 0,
      refusedAnswer or late or found == Set(),
      requests' = if (late) requests.map(r => if (r.id == w.id) { ...r, byPhone: false } else r) else requests,
      waiters' = waiters.set(c, NO_WAITER),
      last' = { ...NOTHING, kind: "answered", id: w.id, outcome: outcome },
      part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
      closed' = closed, vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, shown' = shown,
      used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict,
      notTaken' = notTaken, ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
    }
  }

  // --- the vault and the unlock ---

  // Vault: opened (or refreshed) or locked. An open vault ends the wait for the unlock.
  action sayVault(isOpen) = {
    val until = if (isOpen) now + VAULT_TIME else 0
    val ends = isOpen and unlock != 0
    all {
      vault' = until,
      told' = until,
      warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm,
      unlock' = if (isOpen) 0 else unlock,
      last' = { ...NOTHING, kind: if (ends) "unlockedOpen" else "none",
                push: if (ends and requests == Set()) "quiet" else "none" },
      part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
      requests' = requests, closed' = closed, waiters' = waiters, refusedAt' = refusedAt, secrets' = secrets, shown' = shown,
      used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict,
      notTaken' = notTaken, ended' = ended, unlockFor' = unlockFor,
    }
  }

  // AskUnlock. keygate sends it only while its vault is locked.
  action askUnlock = all {
    told <= now,
    unlock' = if (phone != "none") now + UNLOCK_TIME else unlock,
    unlockFor' = if (phone != "none") phone else unlockFor,
    last' = { ...NOTHING, push: if (phone != "none") "ring" else "none" },
    part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
    requests' = requests, closed' = closed, waiters' = waiters, vault' = vault, refusedAt' = refusedAt, secrets' = secrets,
    shown' = shown, used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open,
    verdict' = verdict, notTaken' = notTaken, ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm,
  }

  action unlockOver = all {
    unlock != 0,
    unlock' = 0,
    last' = { ...NOTHING, push: if (requests == Set()) "quiet" else "none" },
    part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
    requests' = requests, closed' = closed, waiters' = waiters, vault' = vault, refusedAt' = refusedAt, secrets' = secrets,
    shown' = shown, used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open,
    verdict' = verdict, notTaken' = notTaken, ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
  }

  // NotInVault: keygate refused a request for the vault. locked: the screen is locked too, so nothing waits for the unlock.
  action refuse(locked) = {
    val push = refusedAt == -1 or now >= refusedAt + REFUSAL_GAP
    all {
      unlock' = if (locked) 0 else unlock,
      refusedAt' = if (push) now else refusedAt,
      last' = { ...NOTHING, kind: if (push) "refusalPush" else "throttled", push: if (push) "refusal" else "none",
                before: refusedAt },
      part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
      requests' = requests, closed' = closed, waiters' = waiters, vault' = vault, secrets' = secrets, shown' = shown,
      used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict,
      notTaken' = notTaken, ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
    }
  }

  action tick = all {
    now < MAX_NOW,
    now' = now + 1,
    last' = NOTHING,
    part' = part, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate, requests' = requests,
    closed' = closed, waiters' = waiters, vault' = vault, unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets,
    shown' = shown, used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil, open' = open,
    verdict' = verdict, notTaken' = notTaken, ended' = ended, told' = told, warmUntil' = warmUntil, warmEpoch' = warmEpoch, toldWarm' = toldWarm, unlockFor' = unlockFor,
  }

  action pairingStep = any {
    startPairing,
    nondet a = ADDRESSES.oneOf()
    network(a),
    nondet who = PHONES.oneOf()
    nondet g = GENS.oneOf()
    pair(who, g),
    endPairing,
    nondet who = PHONES.oneOf()
    namePhone(who),
    removePhone,
    tick,
  }

  action requestStep = any {
    ask,
    nondet id = IDS.oneOf()
    nondet signed = Set(true, false).oneOf()
    close(id, signed),
    nondet id = IDS.oneOf()
    notAccepted(id),
    nondet who = PHONES.oneOf()
    nondet c = CONNS.oneOf()
    nondet id = IDS.oneOf()
    nondet writes = Set(true, false).oneOf()
    answer(who, c, id, writes),
    nondet c = CONNS.oneOf()
    wake(c),
    nondet who = PHONES.oneOf()
    namePhone(who),
    removePhone,
    tick,
  }

  action vaultStep = any {
    nondet isOpen = Set(true, false).oneOf()
    sayVault(isOpen),
    askUnlock,
    unlockOver,
    nondet locked = Set(true, false).oneOf()
    refuse(locked),
    // One request, to show that the end of the wait stays quiet while something is asked.
    all { asked == 0, ask },
    nondet signed = Set(true, false).oneOf()
    close(1, signed),
    nondet who = PHONES.oneOf()
    namePhone(who),
    removePhone,
    tick,
  }

  // WarmOffer: keygate arms (with a new epoch and deadline) or disarms warm phone unlock.
  action sayWarm(armed) = {
    val until = if (armed and phone != "none") now + VAULT_TIME else 0
    all {
      armed implies warmEpoch < 2,
      warmUntil' = until,
      warmEpoch' = if (until > 0) warmEpoch + 1 else 0,
      toldWarm' = until,
      last' = NOTHING,
      part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
      requests' = requests, closed' = closed, waiters' = waiters, vault' = vault, unlock' = unlock, refusedAt' = refusedAt,
      secrets' = secrets, shown' = shown, used' = used, user' = user, named' = named, asked' = asked, askedUntil' = askedUntil,
      open' = open, verdict' = verdict, notTaken' = notTaken, ended' = ended, told' = told, unlockFor' = unlockFor,
    }
  }

  // Phone sends a warm unlock/refresh reply or a lock_now command. Forwarded only for the paired phone, and never mutates
  // the bridge's reported vault or warm state on its own.
  action phoneWarmAction(who, isUnlock) = all {
    phone == who,
    isUnlock implies offeredWarm != 0,
    last' = { ...NOTHING, kind: "forwarded", who: who, outcome: if (isUnlock) "warmUnlock" else "lockNow" },
    part' = part, now' = now, phone' = phone, pairing' = pairing, address' = address, candidate' = candidate,
    requests' = requests, closed' = closed, waiters' = waiters, vault' = vault, warmUntil' = warmUntil, warmEpoch' = warmEpoch,
    unlock' = unlock, refusedAt' = refusedAt, secrets' = secrets, shown' = shown, used' = used, user' = user, named' = named,
    asked' = asked, askedUntil' = askedUntil, open' = open, verdict' = verdict, notTaken' = notTaken, ended' = ended,
    told' = told, toldWarm' = toldWarm, unlockFor' = unlockFor,
  }

  action warmStep = any {
    nondet armed = Set(true, false).oneOf()
    sayWarm(armed),
    nondet isOpen = Set(true, false).oneOf()
    sayVault(isOpen),
    nondet who = PHONES.oneOf()
    nondet isUnlock = Set(true, false).oneOf()
    phoneWarmAction(who, isUnlock),
    nondet who = PHONES.oneOf()
    namePhone(who),
    removePhone,
    tick,
  }

  action step =
    if (part == "pairing") pairingStep
    else if (part == "requests") requestStep
    else if (part == "vault") vaultStep
    else warmStep

  // --- the rules of BRIDGE_SPEC.md ---

  val secretOnce = GENS.forall(g => used.get(g) <= 1)
  val secretFresh = last.kind == "paired" implies (last.id == pairing.secret and now < pairing.until)
  val addressFrozen = last.kind == "paired" implies last.address == shown.get(last.id)
  val oneCandidate = (candidate.who != "none" and pairing.secret != 0) implies candidate.who == user.get(pairing.secret)
  val confirmedByKeygate = candidate.state == "confirmed" implies named.contains(candidate.who)
  val endRefuses = candidate.state == "waiting" implies pairing.secret != 0
  val pairedOnly = and {
    last.kind == "forwarded" implies last.who == phone,
    phone == "none" implies (requests == Set() and unlock == 0 and offered == Set() and offeredWarm == 0 and warmUntil == 0),
  }
  val outcomeTrue = and {
    last.outcome == "signed" implies verdict.get(last.id) == "signed",
    last.outcome == "refused" implies verdict.get(last.id) == "unsigned",
    last.outcome == "notAccepted" implies notTaken.contains(last.id),
  }
  val noResurrection = requests.forall(r => not(ended.contains(r.id)))
  val bounded = closed.length() <= HISTORY and requests.size() <= ROOM
  val endIsTold = (last.kind == "closed" and CONNS.forall(c => waiters.get(c).id != last.id)) implies last.push == "quiet"
  val noStaleOffered = and {
    offered.forall(r => now < askedUntil.get(r.id)),
    offeredWarm != 0 implies now < toldWarm,
  }
  val unlockHonest = and {
    unlock != 0 implies unlockFor == phone,
    unlock > now implies vault <= now,
  }
  val vaultAsTold = vault == told and warmUntil == toldWarm
  val refusalThrottled = last.kind == "refusalPush" implies (last.before == -1 or now - last.before >= REFUSAL_GAP)

  val safety = and {
    secretOnce, secretFresh, addressFrozen, oneCandidate, confirmedByKeygate, endRefuses, pairedOnly, outcomeTrue,
    noResurrection, bounded, endIsTold, noStaleOffered, unlockHonest, vaultAsTold, refusalThrottled,
  }

  // --- reachability: each of these must be violated, or the model never gets there ---

  val neverPaired = candidate.state != "confirmed"
  val neverChurn = not(last.kind == "paired" and address != 0 and address != last.address)
  val neverSecondSecret = not(last.kind == "paired" and last.id == 2)
  val neverExpiredSecret = not(last.kind == "pairDenied" and last.id == pairing.secret and not(pairing.used) and now >= pairing.until)
  val neverSigned = last.outcome != "signed"
  val neverRefused = last.outcome != "refused"
  val neverNotAccepted = last.outcome != "notAccepted"
  val neverNoAnswer = last.outcome != "noAnswer"
  val neverForgotten = last.outcome != "gone"
  val neverExpiredRequest = requests.forall(r => now < r.until)
  val neverRemovedWaiting = not(last.kind == "removed" and last.id > 0)
  val neverSecondRefusalPush = not(last.kind == "refusalPush" and last.before >= 0)
  val neverThrottled = last.kind != "throttled"
  val neverUnlockedInTime = last.kind != "unlockedOpen"
  val neverWarmUnlocked = last.outcome != "warmUnlock"
  val neverWarmLocked = last.outcome != "lockNow"
}
