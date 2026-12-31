// Formal model of the shared mobile app state machine (crates/keygate-app).
// Checked exhaustively with TLC via scripts/verify-app-formal.sh.
// See formal/APP_SPEC.md for the human-readable rules.

module app {
  pure val MAX_NOW = 2
  pure val WAIT = 1
  pure val REQ_TIME = 2
  pure val MAX_EPOCH = 2
  pure val MAX_ATTEMPTS = 2
  pure val LISTS = Set(1, 2)
  pure val CHOICES = Set("once", "window")
  pure val OUTCOMES = Set("signed", "refused", "gone", "not_accepted", "no_answer", "error")
  pure val NOTICE_KINDS = Set("none", "waiting", "unlock", "unknown", "refused")

  type Req = {
    id: int,
    handle: int,
    valid: bool,
    knownServer: bool,
    until: int,
  }

  type OpenReq = {
    active: bool,
    req: Req,
    others: bool,
    busy: bool,
    fingerActive: bool,
    attempt: int,
    choice: str,
    closed: bool,
    approving: bool,
    ending: str,
  }

  type PendingFinger = {
    epoch: int,
    attempt: int,
    reqId: int,
    handle: int,
    choice: str,
  }

  type PendingConfirm = {
    epoch: int,
    attempt: int,
    list: int,
  }

  type Event = {
    kind: str,
    accepted: bool,
    cbEpoch: int,
    fetchedReq: Req,
    fetchedList: int,
    tappedChoice: str,
    fingerSigned: bool,
    confirmYes: bool,
    sentApproval: bool,
    sentAttempt: int,
    sentHandle: int,
    sentChoice: str,
    confirmedAttempt: int,
    abandonedFinger: bool,
  }

  pure val NO_REQ: Req = { id: 0, handle: 0, valid: false, knownServer: false, until: 0 }
  pure val NO_OPEN: OpenReq = {
    active: false, req: NO_REQ, others: false, busy: false, fingerActive: false,
    attempt: 0, choice: "none", closed: false, approving: false, ending: "none",
  }
  pure val NOTHING: Event = {
    kind: "init", accepted: false, cbEpoch: 0, fetchedReq: NO_REQ, fetchedList: 0,
    tappedChoice: "none", fingerSigned: false, confirmYes: false,
    sentApproval: false, sentAttempt: 0, sentHandle: 0, sentChoice: "none", confirmedAttempt: 0, abandonedFinger: false,
  }

  // --- Model state ---
  var now: int
  var epoch: int
  var paired: bool
  var screen: str
  var guardSince: int
  var storedList: int
  var snapList: int
  var snapReq: Req
  var open: OpenReq
  var shownList: int
  var listSeen: bool
  var confirmPending: bool
  var confirmAttempt: int
  var nextAttempt: int
  var nextConfirmAttempt: int
  var pendingFingers: Set[PendingFinger]
  var pendingConfirms: Set[PendingConfirm]
  var pendingAnswerEpoch: int
  var pendingAnswerReqId: int
  var pendingAnswerApproving: bool
  var last: Event

  // --- Independent ghost state (never read by transitions, only by invariants) ---
  var ghostChangedAt: int
  var ghostPrevChangedAt: int
  var ghostPrevEpoch: int
  var ghostPrevPaired: bool
  var ghostPrevStored: int
  var ghostPrevSnapList: int
  var ghostPrevSnapReq: Req
  var ghostPrevOpen: OpenReq
  var ghostPrevScreen: str
  var ghostSeenList: int
  var ghostTappedList: int
  var ghostPrevTappedList: int
  var ghostTappedConfirmAttempt: int
  var ghostPrevTappedConfirmAttempt: int
  var ghostAnswerFromApprove: bool
  var ghostSignedOk: bool

  // --- Helpers ---

  pure def guardCounts(t: int, since: int): bool = t >= since + WAIT

  pure def choiceOffered(r: Req, c: str): bool =
    r.valid and (c == "once" or (r.knownServer and c == "window"))

  pure def noticeShownAfter(kind: str, quiet: bool, up: bool): bool =
    not(quiet) or (up and kind != "unknown")

  pure def noticeHasDetail(kind: str, locked: bool): bool =
    not(locked) and (kind == "waiting" or kind == "refused")

  // --- Init ---

  action init = all {
    now' = 0,
    epoch' = 1,
    paired' = true,
    screen' = "home",
    guardSince' = 0,
    storedList' = 1,
    snapList' = 1,
    snapReq' = NO_REQ,
    open' = NO_OPEN,
    shownList' = 0,
    listSeen' = false,
    confirmPending' = false,
    confirmAttempt' = 0,
    nextAttempt' = 1,
    nextConfirmAttempt' = 1,
    pendingFingers' = Set(),
    pendingConfirms' = Set(),
    pendingAnswerEpoch' = 0,
    pendingAnswerReqId' = 0,
    pendingAnswerApproving' = false,
    last' = NOTHING,
    ghostChangedAt' = 0,
    ghostPrevChangedAt' = 0,
    ghostPrevEpoch' = 1,
    ghostPrevPaired' = true,
    ghostPrevStored' = 1,
    ghostPrevSnapList' = 1,
    ghostPrevSnapReq' = NO_REQ,
    ghostPrevOpen' = NO_OPEN,
    ghostPrevScreen' = "home",
    ghostSeenList' = 0,
    ghostTappedList' = 0,
    ghostPrevTappedList' = 0,
    ghostTappedConfirmAttempt' = 0,
    ghostPrevTappedConfirmAttempt' = 0,
    ghostAnswerFromApprove' = false,
    ghostSignedOk' = false,
  }

  // --- Actions ---

  // Monotonic clock advances by 1 (independent of the UI's periodic tick).
  action advanceClock = all {
    now < MAX_NOW,
    all {
      now' = now + 1,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = guardSince,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "clock" },
      ghostChangedAt' = ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // UI periodic tick: closes an open idle request if its deadline has passed.
  action uiTick = all {
    open.active and not(open.closed) and not(open.busy) and now >= open.req.until,
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = now,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = { ...open, closed: true, ending: "ended" },
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "ui_tick" },
      ghostChangedAt' = now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // Layout or window focus changed: resets tap guard.
  action shown = all {
    guardSince < now or ghostChangedAt < now,
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = now,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "shown" },
      ghostChangedAt' = now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // A snapshot arrives from the PC (possibly stale, or with a gone/changed/updated request or new list).
  action fetchDone(cbEpoch: int, nextReq: Req, newList: int): bool = all {
    val stale = cbEpoch != epoch or not(paired)
    val canFollow = not(stale) and open.active and not(open.closed) and (not(open.busy) or open.fingerActive)
    val sameId = nextReq.id == open.req.id and nextReq.id != 0
    val changed = sameId and (nextReq.handle != open.req.handle or nextReq.valid != open.req.valid)
    val gone = not(sameId)
    val shouldClose = canFollow and (gone or changed)
    val updateDeadline = canFollow and sameId and not(changed)
    val abandoned = shouldClose and open.fingerActive
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = if (shouldClose) now else guardSince,
      storedList' = storedList,
      snapList' = if (stale) snapList else newList,
      snapReq' = if (stale) snapReq else nextReq,
      open' = if (shouldClose) {
        ...open, closed: true, busy: false, fingerActive: false, ending: "ended",
      } else if (updateDeadline) {
        ...open, req: { ...open.req, until: nextReq.until },
      } else open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = {
        ...NOTHING,
        kind: "fetch_done",
        cbEpoch: cbEpoch,
        fetchedReq: nextReq,
        fetchedList: newList,
        abandonedFinger: abandoned,
      },
      ghostChangedAt' = if (shouldClose) now else ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // A fetch fails: clears the snapshot, keeps any open request intact.
  action fetchFailed(cbEpoch: int): bool = all {
    val stale = cbEpoch != epoch or not(paired)
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = guardSince,
      storedList' = storedList,
      snapList' = if (stale) snapList else 0,
      snapReq' = if (stale) snapReq else NO_REQ,
      open' = open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "fetch_failed", cbEpoch: cbEpoch },
      ghostChangedAt' = ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // User opens the waiting request from Home.
  action openRequest = all {
    paired,
    screen == "home",
    not(open.active),
    snapReq.id != 0,
    now < snapReq.until,
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = "approval",
      guardSince' = now,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = {
        active: true, req: snapReq, others: false, busy: false, fingerActive: false,
        attempt: 0, choice: "none", closed: false, approving: false, ending: "none",
      },
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "open_request", accepted: true },
      ghostChangedAt' = now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = 0,
      ghostTappedList' = 0,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = 0,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = false,
      ghostSignedOk' = false,
    }
  }

  // User expands "Other times" on the Approval screen.
  action otherTimes = all {
    open.active,
    screen == "approval",
    not(open.others),
    val guardOk = guardCounts(now, guardSince)
    val ok = not(open.closed) and not(open.busy) and now < open.req.until and guardOk
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = if (ok) now else guardSince,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = if (ok) { ...open, others: true } else open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "other_times", accepted: ok },
      ghostChangedAt' = if (ok) now else ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // User taps Approve(choice) on the Approval screen.
  action approve(choice: str): bool = all {
    open.active,
    screen == "approval",
    nextAttempt <= MAX_ATTEMPTS,
    val guardOk = guardCounts(now, guardSince)
    val offered = choiceOffered(open.req, choice)
    val canAct = not(open.closed) and not(open.busy) and now < open.req.until and guardOk
    val ok = canAct and offered
    val att = nextAttempt
    val pf: PendingFinger = { epoch: epoch, attempt: att, reqId: open.req.id, handle: open.req.handle, choice: choice }
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = guardSince,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = if (ok) { ...open, busy: true, fingerActive: true, attempt: att, choice: choice, approving: true } else open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = if (ok) nextAttempt + 1 else nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = if (ok) pendingFingers.union(Set(pf)) else pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = {
        ...NOTHING,
        kind: "approve",
        accepted: ok,
        tappedChoice: choice,
      },
      ghostChangedAt' = ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // Biometric prompt finishes for one pending prompt (either with a signature or cancelled).
  action fingerDone(pf: PendingFinger, signed: bool): bool = all {
    pendingFingers.contains(pf),
    val stale = pf.epoch != epoch
    val matchOpen = not(stale)
      and open.active
      and not(open.closed)
      and open.fingerActive
      and pf.attempt == open.attempt
      and pf.reqId == open.req.id
      and pf.handle == open.req.handle
    val expired = matchOpen and signed and now >= open.req.until
    val send = matchOpen and signed and now < open.req.until
    val cancelled = matchOpen and not(signed)
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = if (expired or cancelled) now else guardSince,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = if (send) { ...open, fingerActive: false, busy: true, approving: true }
              else if (expired) { ...open, fingerActive: false, busy: false, closed: true, ending: "ended" }
              else if (cancelled) { ...open, fingerActive: false, busy: false }
              else open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers.exclude(Set(pf)),
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = if (send) epoch else pendingAnswerEpoch,
      pendingAnswerReqId' = if (send) open.req.id else pendingAnswerReqId,
      pendingAnswerApproving' = if (send) true else pendingAnswerApproving,
      last' = {
        ...NOTHING,
        kind: "finger_done",
        accepted: send,
        cbEpoch: pf.epoch,
        fingerSigned: signed,
        sentApproval: send,
        sentAttempt: if (send) pf.attempt else 0,
        sentHandle: if (send) pf.handle else 0,
        sentChoice: if (send) pf.choice else "none",
      },
      ghostChangedAt' = if (expired or cancelled) now else ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = if (send) true else ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // User taps Deny on the Approval screen.
  action deny = all {
    open.active,
    screen == "approval",
    val guardOk = guardCounts(now, guardSince)
    val ok = not(open.closed) and not(open.busy) and now < open.req.until and guardOk
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = guardSince,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = if (ok) { ...open, busy: true, approving: false } else open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = if (ok) epoch else pendingAnswerEpoch,
      pendingAnswerReqId' = if (ok) open.req.id else pendingAnswerReqId,
      pendingAnswerApproving' = if (ok) false else pendingAnswerApproving,
      last' = { ...NOTHING, kind: "deny", accepted: ok },
      ghostChangedAt' = ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = if (ok) false else ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // PC responds to an in-flight approval or denial.
  action answerDone(cbEpoch: int, cbReqId: int, outcome: str): bool = all {
    pendingAnswerEpoch != 0,
    val stale = cbEpoch != epoch
    val matchOpen = not(stale) and open.active and open.req.id == cbReqId and open.busy and not(open.fingerActive)
    val retryable = outcome == "not_accepted"
    val nextEnding = if (outcome == "signed" and pendingAnswerApproving) "signed" else "ended"
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = if (matchOpen) now else guardSince,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = if (matchOpen and retryable) { ...open, busy: false }
              else if (matchOpen) { ...open, busy: false, closed: true, ending: nextEnding }
              else open,
      shownList' = shownList,
      listSeen' = listSeen,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = if (matchOpen or stale) 0 else pendingAnswerEpoch,
      pendingAnswerReqId' = if (matchOpen or stale) 0 else pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = {
        ...NOTHING,
        kind: "answer_done",
        accepted: matchOpen,
        cbEpoch: cbEpoch,
      },
      ghostChangedAt' = if (matchOpen) now else ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = ghostSeenList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = if (matchOpen) false else ghostAnswerFromApprove,
      ghostSignedOk' = if (matchOpen and not(retryable) and outcome == "signed" and ghostAnswerFromApprove) true else ghostSignedOk,
    }
  }

  // User navigates back (blocked while busy on Approval).
  action back = all {
    screen != "home" and screen != "welcome",
    val blocked = screen == "approval" and open.busy
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = if (blocked) screen else "home",
      guardSince' = if (blocked) guardSince else now,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = if (blocked) open else NO_OPEN,
      shownList' = if (blocked) shownList else 0,
      listSeen' = if (blocked) listSeen else false,
      confirmPending' = if (blocked) confirmPending else false,
      confirmAttempt' = if (blocked) confirmAttempt else 0,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "back", accepted: not(blocked) },
      ghostChangedAt' = if (blocked) ghostChangedAt else now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = if (blocked) ghostSeenList else 0,
      ghostTappedList' = if (blocked) ghostTappedList else 0,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = if (blocked) ghostTappedConfirmAttempt else 0,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = if (blocked) ghostAnswerFromApprove else false,
      ghostSignedOk' = if (blocked) ghostSignedOk else false,
    }
  }

  // --- Key/Server List Confirmation ---

  action showList = all {
    paired,
    screen == "home",
    snapList != 0,
    snapList != storedList or storedList == 0,
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = "keys",
      guardSince' = now,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = NO_OPEN,
      shownList' = snapList,
      listSeen' = false,
      confirmPending' = false,
      confirmAttempt' = 0,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "show_list", accepted: true },
      ghostChangedAt' = now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = 0,
      ghostTappedList' = 0,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = 0,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = false,
      ghostSignedOk' = false,
    }
  }

  action markListSeen = all {
    screen == "keys",
    not(listSeen),
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = screen,
      guardSince' = now,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = open,
      shownList' = shownList,
      listSeen' = true,
      confirmPending' = confirmPending,
      confirmAttempt' = confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "list_seen", accepted: true },
      ghostChangedAt' = now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = shownList,
      ghostTappedList' = ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  action takeList = all {
    screen == "keys",
    nextConfirmAttempt <= MAX_ATTEMPTS,
    val guardOk = guardCounts(now, guardSince)
    val sameList = snapList == shownList and shownList != 0
    val ok = not(confirmPending) and listSeen and guardOk and sameList
    val staleGoHome = not(confirmPending) and listSeen and guardOk and not(sameList)
    val att = nextConfirmAttempt
    val pc: PendingConfirm = { epoch: epoch, attempt: att, list: shownList }
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = if (staleGoHome) "home" else screen,
      guardSince' = if (staleGoHome) now else guardSince,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = open,
      shownList' = if (staleGoHome) 0 else shownList,
      listSeen' = if (staleGoHome) false else listSeen,
      confirmPending' = if (ok) true else confirmPending,
      confirmAttempt' = if (ok) att else confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = if (ok) nextConfirmAttempt + 1 else nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = if (ok) pendingConfirms.union(Set(pc)) else pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "take_list", accepted: ok },
      ghostChangedAt' = if (staleGoHome) now else ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = if (staleGoHome) 0 else ghostSeenList,
      ghostTappedList' = if (ok) shownList else if (staleGoHome) 0 else ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = if (ok) att else if (staleGoHome) 0 else ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  action confirmListDone(pc: PendingConfirm, yes: bool): bool = all {
    pendingConfirms.contains(pc),
    val stale = pc.epoch != epoch
    val valid = not(stale)
      and paired
      and screen == "keys"
      and confirmPending
      and pc.attempt == confirmAttempt
      and shownList == pc.list
    val sameList = valid and snapList == pc.list
    val adopt = sameList and yes
    val staleGoHome = valid and yes and not(sameList)
    val rejected = valid and not(yes)
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = if (adopt or staleGoHome) "home" else screen,
      guardSince' = if (adopt or staleGoHome or rejected) now else guardSince,
      storedList' = if (adopt) pc.list else storedList,
      snapList' = if (adopt) 0 else snapList,
      snapReq' = if (adopt) NO_REQ else snapReq,
      open' = open,
      shownList' = if (adopt or staleGoHome) 0 else shownList,
      listSeen' = if (adopt or staleGoHome) false else listSeen,
      confirmPending' = if (valid) false else confirmPending,
      confirmAttempt' = if (valid) 0 else confirmAttempt,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms.exclude(Set(pc)),
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = {
        ...NOTHING,
        kind: "confirm_list_done",
        accepted: adopt,
        cbEpoch: pc.epoch,
        confirmYes: yes,
        confirmedAttempt: if (adopt) pc.attempt else 0,
      },
      ghostChangedAt' = if (adopt or staleGoHome or rejected) now else ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = if (adopt or staleGoHome) 0 else ghostSeenList,
      ghostTappedList' = if (adopt or staleGoHome) 0 else ghostTappedList,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = if (valid) 0 else ghostTappedConfirmAttempt,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = ghostAnswerFromApprove,
      ghostSignedOk' = ghostSignedOk,
    }
  }

  // --- Unpair & Re-pair (Epoch Bump) ---

  action askRemove = all {
    paired,
    screen == "home",
    all {
      now' = now,
      epoch' = epoch,
      paired' = paired,
      screen' = "remove",
      guardSince' = now,
      storedList' = storedList,
      snapList' = snapList,
      snapReq' = snapReq,
      open' = NO_OPEN,
      shownList' = 0,
      listSeen' = false,
      confirmPending' = false,
      confirmAttempt' = 0,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "ask_remove", accepted: true },
      ghostChangedAt' = now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = 0,
      ghostTappedList' = 0,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = 0,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = false,
      ghostSignedOk' = false,
    }
  }

  action remove = all {
    screen == "remove",
    epoch < MAX_EPOCH,
    val guardOk = guardCounts(now, guardSince)
    all {
      now' = now,
      epoch' = if (guardOk) epoch + 1 else epoch,
      paired' = if (guardOk) false else paired,
      screen' = if (guardOk) "welcome" else screen,
      guardSince' = if (guardOk) now else guardSince,
      storedList' = if (guardOk) 0 else storedList,
      snapList' = if (guardOk) 0 else snapList,
      snapReq' = if (guardOk) NO_REQ else snapReq,
      open' = if (guardOk) NO_OPEN else open,
      shownList' = 0,
      listSeen' = false,
      confirmPending' = false,
      confirmAttempt' = 0,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "remove", accepted: guardOk },
      ghostChangedAt' = if (guardOk) now else ghostChangedAt,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = 0,
      ghostTappedList' = 0,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = 0,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = false,
      ghostSignedOk' = false,
    }
  }

  // Re-pair after unpairing: starts with an empty stored list (0) and the new epoch.
  action rePair = all {
    not(paired),
    screen == "welcome",
    all {
      now' = now,
      epoch' = epoch,
      paired' = true,
      screen' = "home",
      guardSince' = now,
      storedList' = 0,
      snapList' = 0,
      snapReq' = NO_REQ,
      open' = NO_OPEN,
      shownList' = 0,
      listSeen' = false,
      confirmPending' = false,
      confirmAttempt' = 0,
      nextAttempt' = nextAttempt,
      nextConfirmAttempt' = nextConfirmAttempt,
      pendingFingers' = pendingFingers,
      pendingConfirms' = pendingConfirms,
      pendingAnswerEpoch' = pendingAnswerEpoch,
      pendingAnswerReqId' = pendingAnswerReqId,
      pendingAnswerApproving' = pendingAnswerApproving,
      last' = { ...NOTHING, kind: "re_pair", accepted: true },
      ghostChangedAt' = now,
      ghostPrevChangedAt' = ghostChangedAt,
      ghostPrevEpoch' = epoch,
      ghostPrevPaired' = paired,
      ghostPrevStored' = storedList,
      ghostPrevSnapList' = snapList,
      ghostPrevSnapReq' = snapReq,
      ghostPrevOpen' = open,
      ghostPrevScreen' = screen,
      ghostSeenList' = 0,
      ghostTappedList' = 0,
      ghostPrevTappedList' = ghostTappedList,
      ghostTappedConfirmAttempt' = 0,
      ghostPrevTappedConfirmAttempt' = ghostTappedConfirmAttempt,
      ghostAnswerFromApprove' = false,
      ghostSignedOk' = false,
    }
  }

  // --- Next-State Relation ---

  pure def candidateReqs(t: int): Set[Req] = Set(
    NO_REQ,
    { id: 1, handle: 1, valid: true, knownServer: true, until: t + REQ_TIME },
    { id: 1, handle: 1, valid: true, knownServer: false, until: t + REQ_TIME },
    { id: 1, handle: 1, valid: false, knownServer: false, until: t + REQ_TIME },
    { id: 1, handle: 2, valid: true, knownServer: true, until: t + REQ_TIME },
    { id: 2, handle: 1, valid: true, knownServer: true, until: t + REQ_TIME },
  )

  action step = any {
    advanceClock,
    uiTick,
    shown,
    nondet cbE = Set(1, epoch).oneOf()
    nondet r = candidateReqs(now).oneOf()
    nondet nL = LISTS.oneOf()
    fetchDone(cbE, r, nL),
    nondet cbE = Set(1, epoch).oneOf()
    fetchFailed(cbE),
    openRequest,
    otherTimes,
    nondet c = CHOICES.oneOf()
    approve(c),
    nondet pf = pendingFingers.oneOf()
    nondet s = Set(true, false).oneOf()
    fingerDone(pf, s),
    deny,
    nondet o = OUTCOMES.oneOf()
    answerDone(pendingAnswerEpoch, pendingAnswerReqId, o),
    back,
    showList,
    markListSeen,
    takeList,
    nondet pc = pendingConfirms.oneOf()
    nondet y = Set(true, false).oneOf()
    confirmListDone(pc, y),
    askRemove,
    remove,
    rePair,
  }

  // --- Safety Invariants (Rules 1-9, checked directly against raw events & independent ghosts) ---

  // Rule 1: Every security-sensitive tap requires WAIT since the last screen/button change (ghostPrevChangedAt).
  val tapGuardBlocksEarly =
    (last.kind.in(Set("approve", "deny", "other_times", "take_list", "remove")) and last.accepted)
      implies (now >= ghostPrevChangedAt + WAIT)

  // Rule 2: Starting biometric signing requires valid, offered (Once only for unknown server), unexpired, unclosed, idle,
  // and binds the active prompt's choice to the tapped choice without altering the open request.
  val noSignInvalidOrUnoffered =
    (last.kind == "approve" and last.accepted) implies (
      ghostPrevOpen.active
      and ghostPrevOpen.req.valid
      and (last.tappedChoice == "once" or (ghostPrevOpen.req.knownServer and last.tappedChoice == "window"))
      and now < ghostPrevOpen.req.until
      and not(ghostPrevOpen.closed)
      and not(ghostPrevOpen.busy)
      and open.active
      and open.busy
      and open.fingerActive
      and open.req == ghostPrevOpen.req
      and open.choice == last.tappedChoice
    )

  // Rule 3: Sending an approval requires biometric success (signed), matching epoch, and matching the active pre-send
  // open prompt (active, not closed, fingerActive, unexpired, attempt, handle, choice), clearing only fingerActive.
  val noLateOrStaleSend =
    last.sentApproval implies (
      last.fingerSigned
      and last.cbEpoch == ghostPrevEpoch
      and ghostPrevOpen.active
      and not(ghostPrevOpen.closed)
      and ghostPrevOpen.fingerActive
      and now < ghostPrevOpen.req.until
      and last.sentAttempt == ghostPrevOpen.attempt
      and last.sentHandle == ghostPrevOpen.req.handle
      and last.sentChoice == ghostPrevOpen.choice
      and open == { ...ghostPrevOpen, fingerActive: false }
    )

  // Rule 4: Current-epoch fetch records the raw incoming snapshot; gone or changed request closes immediately and
  // abandons active prompt (never on unchanged/non-closing fetch); never swapped, reopened, or auto-opened;
  // unchanged fetch updates only deadline; failed fetch clears snapshot without closing open request.
  val goneOrChangedClosesAndAbandons =
    ((last.kind == "fetch_done" and last.cbEpoch == ghostPrevEpoch and ghostPrevPaired) implies (
      screen == ghostPrevScreen
      and snapReq == last.fetchedReq
      and snapList == last.fetchedList
      and (if (not(ghostPrevOpen.active) or ghostPrevOpen.closed or (ghostPrevOpen.busy and not(ghostPrevOpen.fingerActive))) (
        open == ghostPrevOpen and not(last.abandonedFinger)
      ) else (
        val same = last.fetchedReq.id == ghostPrevOpen.req.id
          and last.fetchedReq.id != 0
          and last.fetchedReq.handle == ghostPrevOpen.req.handle
          and last.fetchedReq.valid == ghostPrevOpen.req.valid
        if (not(same)) (
          open.active
          and open.req == ghostPrevOpen.req
          and open.closed
          and not(open.busy)
          and not(open.fingerActive)
          and last.abandonedFinger == ghostPrevOpen.fingerActive
        ) else (
          open == { ...ghostPrevOpen, req: { ...ghostPrevOpen.req, until: last.fetchedReq.until } }
          and not(last.abandonedFinger)
        )
      ))
    ))
    and ((last.kind == "fetch_failed" and last.cbEpoch == ghostPrevEpoch and ghostPrevPaired) implies (
      open == ghostPrevOpen and snapList == 0 and snapReq == NO_REQ and not(last.abandonedFinger)
    ))
    and ((last.kind != "fetch_done") implies not(last.abandonedFinger))

  // Rule 5: While busy, no second approve/deny/otherTimes or back is accepted.
  val noSecondAnswerWhileBusy =
    (last.kind.in(Set("back", "approve", "deny", "other_times")) and ghostPrevOpen.active and ghostPrevOpen.busy)
      implies not(last.accepted)

  // Rule 6: storedList changes ONLY on confirm_list_done (with yes == true, to the scrolled, tapped, matching-attempt,
  // still-current list) or on remove (to 0).
  val listTakeExactAndSeen =
    (storedList != ghostPrevStored implies (
      (last.kind == "remove" and storedList == 0)
      or (
        last.kind == "confirm_list_done"
        and last.accepted
        and last.confirmYes
        and last.cbEpoch == ghostPrevEpoch
        and last.confirmedAttempt == ghostPrevTappedConfirmAttempt
        and last.confirmedAttempt != 0
        and storedList == ghostPrevTappedList
        and storedList == ghostPrevSnapList
        and storedList != 0
      )
    ))
    and ((last.kind == "take_list" and last.accepted) implies (
      ghostSeenList == shownList and shownList == snapList and shownList != 0
    ))

  // Rule 7: Unpairing bumps epoch and clears pairing/lists; non-remove keeps epoch; stale-epoch callbacks change nothing.
  val epochDropsStaleCallbacks =
    (if (last.kind == "remove" and last.accepted) (
      epoch == ghostPrevEpoch + 1 and not(paired) and storedList == 0 and snapList == 0 and snapReq == NO_REQ and not(open.active)
    ) else (
      epoch == ghostPrevEpoch
    ))
    and (not(paired) implies (storedList == 0 and snapList == 0 and not(open.active)))
    and ((last.kind.in(Set("fetch_done", "fetch_failed", "finger_done", "confirm_list_done", "answer_done"))
         and (last.cbEpoch != ghostPrevEpoch or not(ghostPrevPaired))) implies (
      not(last.accepted)
      and not(last.sentApproval)
      and paired == ghostPrevPaired
      and storedList == ghostPrevStored
      and snapList == ghostPrevSnapList
      and snapReq == ghostPrevSnapReq
      and open == ghostPrevOpen
      and screen == ghostPrevScreen
    ))

  // Rule 8: Locked screen never shows details; quiet push never brings back or shows Unknown.
  val lockScreenRedactsDetails =
    now >= 0 and NOTICE_KINDS.forall(kind =>
      Set(true, false).forall(locked =>
        Set(true, false).forall(quiet =>
          Set(true, false).forall(up => {
            val s = noticeShownAfter(kind, quiet, up)
            val detail = if (s) noticeHasDetail(kind, locked) else false
            (locked implies not(detail))
              and ((quiet and not(up)) implies not(s))
              and ((quiet and kind == "unknown") implies not(s))
          })
        )
      )
    )

  // Rule 9: "signed" occurs ONLY from an explicit Outcome::Signed for an approved (never denied) request.
  val onlyPcOutcomeSaysSigned =
    (open.active and open.ending == "signed")
      implies (open.closed and ghostSignedOk)

  val safety = all {
    tapGuardBlocksEarly,
    noSignInvalidOrUnoffered,
    noLateOrStaleSend,
    goneOrChangedClosesAndAbandons,
    noSecondAnswerWhileBusy,
    listTakeExactAndSeen,
    epochDropsStaleCallbacks,
    lockScreenRedactsDetails,
    onlyPcOutcomeSaysSigned,
  }

  // --- Reachability checks (each must be VIOLATED, proving the scenario is reachable) ---

  val neverSigned = not(open.active and open.ending == "signed")
  val neverAbandonedFinger = not(last.abandonedFinger)
  val neverAdoptedList = not(last.kind == "confirm_list_done" and last.accepted)
  val neverDroppedStaleEpoch = not(last.kind == "fetch_done" and last.cbEpoch != ghostPrevEpoch)
  val neverBlockedEarlyTap = not(last.kind == "approve" and not(last.accepted) and now < ghostPrevChangedAt + WAIT)
  val neverBlockedInvalidApprove = not(last.kind == "approve" and not(last.accepted) and not(ghostPrevOpen.req.valid))
}
