// -*- mode: Bluespec; -*-
// Agent-side UI supervisor state machine for the inherited-pipe IPC between
// keygate-host and the on-demand desktop UI process (keygate-ui). The plain-English contract is UI_SPEC.md.
module ui {
  pure val ASKS = 2          // requests in one run
  pure val MAX_SESSIONS = 2  // UI process spawns in one run
  pure val DEAF = 1          // stands for 500 ms after Visible arrives
  pure val ASK_TIME = 2      // request lifetime
  pure val MAX_NOW = 3       // discrete time horizon
  pure val MAX_GEN = 3       // finite bound on layoutGen bumps in one run

  pure val IDS = 1.to(ASKS)
  pure val CLICK_KINDS = Set("approve", "deny")

  type VisMsg = { s: int, g: int }
  type Event = {
    kind: str,
    session: int,
    req: int,
    gen: int,
    visAt: int,
    reqUntil: int,
    clickKind: str,
    wasOpen: bool,
    wasClosedBefore: bool,
    wasDeadSession: bool,
    wasLocked: bool,
    openBefore: int -> int,
    closedBefore: Set[int],
  }

  pure val EMPTY_REQS = IDS.mapBy(_ => 0)
  pure val NOTHING: Event = {
    kind: "none",
    session: 0,
    req: 0,
    gen: 0,
    visAt: -1,
    reqUntil: 0,
    clickKind: "none",
    wasOpen: false,
    wasClosedBefore: false,
    wasDeadSession: false,
    wasLocked: false,
    openBefore: EMPTY_REQS,
    closedBefore: Set(),
  }

  // --- what the agent's UiSupervisor keeps ---
  var now: int
  var liveSession: int       // 0 = no live UI process; 1..=MAX_SESSIONS = active child
  var nextSession: int       // next session_id to allocate
  var layoutGen: int         // monotonic layout generation; bumps on any layout change
  var visibleAt: int         // -1 until Visible(liveSession, layoutGen) arrives
  var openReqs: int -> int   // req_id -> until (0 = not shown on screen)
  var hiddenReqs: int -> int // req_id -> until (temporarily hidden on screen lock, not closed)
  var mainOpen: bool         // whether user has the main window open
  var locked: bool           // whether the vault is locked

  // --- ghost / reality state (never read by supervisor decisions) ---
  var asked: int
  var closedReqs: Set[int]
  var quitSessions: Set[int]
  var deadSessions: Set[int]
  var sentVis: Set[VisMsg]   // (session, gen) pairs sent by agent to UI (eligible to produce Visible/Click)
  var seenVis: Set[VisMsg]   // (session, gen) pairs for which UI actually delivered Visible
  var everCrashed: bool
  var everIdleExited: bool
  var last: Event

  def hasOpen = IDS.exists(r => openReqs.get(r) > 0)

  action init = all {
    now' = 0,
    liveSession' = 0,
    nextSession' = 1,
    layoutGen' = 0,
    visibleAt' = -1,
    openReqs' = EMPTY_REQS,
    hiddenReqs' = EMPTY_REQS,
    mainOpen' = false,
    locked' = false,
    asked' = 0,
    closedReqs' = Set(),
    quitSessions' = Set(),
    deadSessions' = Set(),
    sentVis' = Set(),
    seenVis' = Set(),
    everCrashed' = false,
    everIdleExited' = false,
    last' = NOTHING,
  }

  // Advance discrete time by 1; expire any open or hidden requests whose deadline has passed.
  action tick = all {
    now < MAX_NOW,
    val nextNow = now + 1
    val expiringOpen = IDS.filter(r => openReqs.get(r) > 0 and nextNow >= openReqs.get(r))
    val expiringHidden = IDS.filter(r => hiddenReqs.get(r) > 0 and nextNow >= hiddenReqs.get(r))
    val nextOpen = IDS.mapBy(r => if (expiringOpen.contains(r)) 0 else openReqs.get(r))
    val nextHidden = IDS.mapBy(r => if (expiringHidden.contains(r)) 0 else hiddenReqs.get(r))
    val stillHasOpen = IDS.exists(r => nextOpen.get(r) > 0)
    val layoutChanged = expiringOpen != Set()
    val shouldQuit = liveSession != 0 and not(stillHasOpen) and not(mainOpen)
    val nextGen = if (layoutChanged) layoutGen + 1 else layoutGen
    all {
      now' = nextNow,
      openReqs' = nextOpen,
      hiddenReqs' = nextHidden,
      closedReqs' = closedReqs.union(expiringOpen).union(expiringHidden),
      layoutGen' = nextGen,
      liveSession' = if (shouldQuit) 0 else liveSession,
      visibleAt' = if (shouldQuit or layoutChanged) -1 else visibleAt,
      quitSessions' = if (shouldQuit) quitSessions.union(Set(liveSession)) else quitSessions,
      deadSessions' = if (shouldQuit) deadSessions.union(Set(liveSession)) else deadSessions,
      sentVis' = if (not(shouldQuit) and liveSession != 0 and layoutChanged and stillHasOpen)
                   sentVis.union(Set({ s: liveSession, g: nextGen }))
                 else sentVis,
      everIdleExited' = (everIdleExited or shouldQuit),
      last' = { ...NOTHING, kind: "tick", openBefore: openReqs, closedBefore: closedReqs },
      nextSession' = nextSession,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
    }
  }

  // A new SSH approval request arrives at the agent.
  action arrive = all {
    asked < ASKS,
    liveSession != 0 or nextSession <= MAX_SESSIONS,
    val r = asked + 1
    val canSpawn = liveSession == 0 and nextSession <= MAX_SESSIONS
    val s = if (liveSession != 0) liveSession else nextSession
    val g = layoutGen + 1
    all {
      asked' = r,
      openReqs' = openReqs.set(r, now + ASK_TIME),
      liveSession' = s,
      nextSession' = if (canSpawn) nextSession + 1 else nextSession,
      layoutGen' = g,
      visibleAt' = -1,
      sentVis' = sentVis.union(Set({ s: s, g: g })),
      last' = {
        ...NOTHING,
        kind: if (canSpawn and everIdleExited) "arrive_after_idle" else "arrive",
        session: s,
        req: r,
        gen: g,
        openBefore: openReqs,
        closedBefore: closedReqs,
      },
      now' = now,
      hiddenReqs' = hiddenReqs,
      mainOpen' = mainOpen,
      locked' = locked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      deadSessions' = deadSessions,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
      everIdleExited' = everIdleExited,
    }
  }

  // Temporarily hide an open request (screen lock -> HideRow) without permanently closing it.
  action hideRow = all {
    hasOpen,
    layoutGen < MAX_GEN,
    nondet r = IDS.filter(x => openReqs.get(x) > 0).oneOf()
    val until = openReqs.get(r)
    val nextOpen = openReqs.set(r, 0)
    val stillHasOpen = IDS.exists(x => nextOpen.get(x) > 0)
    val shouldQuit = liveSession != 0 and not(stillHasOpen) and not(mainOpen)
    val nextGen = layoutGen + 1
    all {
      openReqs' = nextOpen,
      hiddenReqs' = hiddenReqs.set(r, until),
      layoutGen' = nextGen,
      liveSession' = if (shouldQuit) 0 else liveSession,
      visibleAt' = -1,
      quitSessions' = if (shouldQuit) quitSessions.union(Set(liveSession)) else quitSessions,
      deadSessions' = if (shouldQuit) deadSessions.union(Set(liveSession)) else deadSessions,
      sentVis' = if (not(shouldQuit) and liveSession != 0 and stillHasOpen)
                   sentVis.union(Set({ s: liveSession, g: nextGen }))
                 else sentVis,
      everIdleExited' = (everIdleExited or shouldQuit),
      last' = { ...NOTHING, kind: "hide_row", req: r, openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      nextSession' = nextSession,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
    }
  }

  // Re-show a temporarily hidden, unexpired request (screen unlock -> ShowRow with same id).
  action reshowRow = all {
    IDS.exists(x => hiddenReqs.get(x) > 0 and now < hiddenReqs.get(x)),
    liveSession != 0 or nextSession <= MAX_SESSIONS,
    nondet r = IDS.filter(x => hiddenReqs.get(x) > 0 and now < hiddenReqs.get(x)).oneOf()
    val until = hiddenReqs.get(r)
    val canSpawn = liveSession == 0 and nextSession <= MAX_SESSIONS
    val s = if (liveSession != 0) liveSession else nextSession
    val g = layoutGen + 1
    all {
      openReqs' = openReqs.set(r, until),
      hiddenReqs' = hiddenReqs.set(r, 0),
      liveSession' = s,
      nextSession' = if (canSpawn) nextSession + 1 else nextSession,
      layoutGen' = g,
      visibleAt' = -1,
      sentVis' = sentVis.union(Set({ s: s, g: g })),
      last' = { ...NOTHING, kind: "reshow_row", session: s, req: r, gen: g, openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      deadSessions' = deadSessions,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
      everIdleExited' = everIdleExited,
    }
  }

  // Vault locks or unlocks; if requests are open on screen, bump layoutGen and clear visibleAt.
  action toggleLock = all {
    layoutGen < MAX_GEN,
    val nextLocked = not(locked)
    val bump = hasOpen
    val nextGen = if (bump) layoutGen + 1 else layoutGen
    all {
      locked' = nextLocked,
      layoutGen' = nextGen,
      visibleAt' = if (bump) -1 else visibleAt,
      sentVis' = if (bump and liveSession != 0) sentVis.union(Set({ s: liveSession, g: nextGen })) else sentVis,
      last' = { ...NOTHING, kind: "toggle_lock", openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      liveSession' = liveSession,
      nextSession' = nextSession,
      openReqs' = openReqs,
      hiddenReqs' = hiddenReqs,
      mainOpen' = mainOpen,
      asked' = asked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      deadSessions' = deadSessions,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
      everIdleExited' = everIdleExited,
    }
  }

  // UI reports Visible(s, g) after painting frame 1 for layout g.
  action recvVisible = all {
    sentVis != Set(),
    nondet m = sentVis.oneOf()
    val valid = m.s == liveSession and m.g == layoutGen and liveSession != 0 and hasOpen
    all {
      visibleAt' = if (valid and visibleAt == -1) now else visibleAt,
      seenVis' = if (valid) seenVis.union(Set(m)) else seenVis,
      last' = {
        ...NOTHING,
        kind: if (valid) "visible_accepted" else "visible_ignored",
        session: m.s,
        gen: m.g,
        wasDeadSession: deadSessions.contains(m.s) or quitSessions.contains(m.s),
        openBefore: openReqs,
        closedBefore: closedReqs,
      },
      now' = now,
      liveSession' = liveSession,
      nextSession' = nextSession,
      layoutGen' = layoutGen,
      openReqs' = openReqs,
      hiddenReqs' = hiddenReqs,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      deadSessions' = deadSessions,
      sentVis' = sentVis,
      everCrashed' = everCrashed,
      everIdleExited' = everIdleExited,
    }
  }

  // UI reports Click(s, r, g, ck) from any session/gen that was ever shown.
  // Accepting forwards the decision to Machine and bumps layoutGen without permanently closing r.
  action recvClick = all {
    sentVis != Set(),
    asked > 0,
    layoutGen <= MAX_GEN,
    nondet m = sentVis.oneOf()
    nondet r = 1.to(asked).oneOf()
    nondet ck = CLICK_KINDS.oneOf()
    val reqUntil = openReqs.get(r)
    val isOpen = reqUntil > 0 and now < reqUntil
    val sessionOk = m.s == liveSession and liveSession != 0
    val genOk = m.g == layoutGen
    val deafOk = visibleAt != -1 and now >= visibleAt + DEAF
    val lockOk = not(locked) or ck == "deny"
    val accepted = sessionOk and genOk and isOpen and deafOk and lockOk
    val nextGen = if (accepted) layoutGen + 1 else layoutGen
    val rejKind =
      if (not(sessionOk) and deadSessions.contains(m.s)) "rejected_dead_session"
      else if (sessionOk and not(genOk)) "rejected_stale_gen"
      else if (sessionOk and genOk and isOpen and not(deafOk)) "rejected_deaf"
      else if (sessionOk and genOk and isOpen and deafOk and not(lockOk)) "rejected_locked"
      else "rejected"
    all {
      layoutGen' = nextGen,
      visibleAt' = if (accepted) -1 else visibleAt,
      sentVis' = if (accepted) sentVis.union(Set({ s: liveSession, g: nextGen })) else sentVis,
      last' = {
        kind: if (accepted) "accepted" else rejKind,
        session: m.s,
        req: r,
        gen: m.g,
        visAt: visibleAt,
        reqUntil: reqUntil,
        clickKind: ck,
        wasOpen: isOpen,
        wasClosedBefore: closedReqs.contains(r),
        wasDeadSession: deadSessions.contains(m.s) or quitSessions.contains(m.s),
        wasLocked: locked,
        openBefore: openReqs,
        closedBefore: closedReqs,
      },
      now' = now,
      liveSession' = liveSession,
      nextSession' = nextSession,
      openReqs' = openReqs,
      hiddenReqs' = hiddenReqs,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      deadSessions' = deadSessions,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
      everIdleExited' = everIdleExited,
    }
  }

  // Broker permanently closes an open or hidden request (Sign, Refuse, phone approval, cancel).
  action closeExternal = all {
    IDS.exists(x => openReqs.get(x) > 0 or hiddenReqs.get(x) > 0),
    nondet r = IDS.filter(x => openReqs.get(x) > 0 or hiddenReqs.get(x) > 0).oneOf()
    val wasShown = openReqs.get(r) > 0
    val nextOpen = openReqs.set(r, 0)
    val nextHidden = hiddenReqs.set(r, 0)
    val stillHasOpen = IDS.exists(x => nextOpen.get(x) > 0)
    val shouldQuit = wasShown and liveSession != 0 and not(stillHasOpen) and not(mainOpen)
    val nextGen = if (wasShown) layoutGen + 1 else layoutGen
    all {
      openReqs' = nextOpen,
      hiddenReqs' = nextHidden,
      closedReqs' = closedReqs.union(Set(r)),
      layoutGen' = nextGen,
      liveSession' = if (shouldQuit) 0 else liveSession,
      visibleAt' = if (wasShown) -1 else visibleAt,
      quitSessions' = if (shouldQuit) quitSessions.union(Set(liveSession)) else quitSessions,
      deadSessions' = if (shouldQuit) deadSessions.union(Set(liveSession)) else deadSessions,
      sentVis' = if (wasShown and not(shouldQuit) and liveSession != 0 and stillHasOpen)
                   sentVis.union(Set({ s: liveSession, g: nextGen }))
                 else sentVis,
      everIdleExited' = (everIdleExited or shouldQuit),
      last' = { ...NOTHING, kind: "external_close", req: r, openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      nextSession' = nextSession,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
    }
  }

  // UI process crashes or pipe breaks unexpectedly.
  action uiCrash = all {
    liveSession != 0,
    val crashed = liveSession
    all {
      liveSession' = 0,
      visibleAt' = -1,
      deadSessions' = deadSessions.union(Set(crashed)),
      everCrashed' = true,
      last' = { ...NOTHING, kind: "crash", session: crashed, openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      nextSession' = nextSession,
      layoutGen' = layoutGen,
      openReqs' = openReqs,
      hiddenReqs' = hiddenReqs,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      sentVis' = sentVis,
      seenVis' = seenVis,
      everIdleExited' = everIdleExited,
    }
  }

  // Agent respawns UI after a crash while requests are still open (or main window is open).
  action respawnUi = all {
    liveSession == 0,
    hasOpen or mainOpen,
    nextSession <= MAX_SESSIONS,
    val s = nextSession
    val g = layoutGen + 1
    all {
      liveSession' = s,
      nextSession' = nextSession + 1,
      layoutGen' = g,
      visibleAt' = -1,
      sentVis' = if (hasOpen) sentVis.union(Set({ s: s, g: g })) else sentVis,
      last' = { ...NOTHING, kind: "respawn", session: s, gen: g, openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      openReqs' = openReqs,
      hiddenReqs' = hiddenReqs,
      mainOpen' = mainOpen,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      deadSessions' = deadSessions,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
      everIdleExited' = everIdleExited,
    }
  }

  // User opens the main window (never touches waiting requests).
  action openMain = all {
    not(mainOpen),
    liveSession != 0 or nextSession <= MAX_SESSIONS,
    val spawning = liveSession == 0
    val s = if (spawning) nextSession else liveSession
    all {
      mainOpen' = true,
      liveSession' = s,
      nextSession' = if (spawning) nextSession + 1 else nextSession,
      last' = { ...NOTHING, kind: "main_open", session: s, openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      layoutGen' = layoutGen,
      visibleAt' = visibleAt,
      openReqs' = openReqs,
      hiddenReqs' = hiddenReqs,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      quitSessions' = quitSessions,
      deadSessions' = deadSessions,
      sentVis' = sentVis,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
      everIdleExited' = everIdleExited,
    }
  }

  // User closes the main window (never touches waiting requests; quits UI if idle).
  action closeMain = all {
    mainOpen,
    val shouldQuit = liveSession != 0 and not(hasOpen)
    all {
      mainOpen' = false,
      liveSession' = if (shouldQuit) 0 else liveSession,
      visibleAt' = if (shouldQuit) -1 else visibleAt,
      quitSessions' = if (shouldQuit) quitSessions.union(Set(liveSession)) else quitSessions,
      deadSessions' = if (shouldQuit) deadSessions.union(Set(liveSession)) else deadSessions,
      everIdleExited' = (everIdleExited or shouldQuit),
      last' = { ...NOTHING, kind: "main_close", session: liveSession, openBefore: openReqs, closedBefore: closedReqs },
      now' = now,
      nextSession' = nextSession,
      layoutGen' = layoutGen,
      openReqs' = openReqs,
      hiddenReqs' = hiddenReqs,
      locked' = locked,
      asked' = asked,
      closedReqs' = closedReqs,
      sentVis' = sentVis,
      seenVis' = seenVis,
      everCrashed' = everCrashed,
    }
  }

  action step = any {
    tick,
    arrive,
    hideRow,
    reshowRow,
    toggleLock,
    recvVisible,
    recvClick,
    closeExternal,
    uiCrash,
    respawnUi,
    openMain,
    closeMain,
  }

  // --- Safety invariants (UI_SPEC.md rules 1-9) ---

  // Rule 1: visibleAt is set only after Visible(liveSession, layoutGen) arrived.
  val visibleBeforeDeaf =
    visibleAt == -1 or (
      liveSession != 0
      and seenVis.contains({ s: liveSession, g: layoutGen })
      and visibleAt <= now
    )

  // Rule 2: No Click accepted before Visible or before DEAF has elapsed.
  val deafBlocksClick =
    last.kind != "accepted" or (last.visAt != -1 and now >= last.visAt + DEAF)

  // Rule 3: Click accepted only for the live session, exact layoutGen, and open unexpired request.
  val exactGenerationOnly =
    last.kind != "accepted" or (
      last.gen == layoutGen - 1
      and last.wasOpen
      and now < last.reqUntil
    )

  // Rule 4: UI crash never approves, denies, or closes any request, and clears liveSession & visibleAt.
  val crashMeansNoAnswer =
    last.kind != "crash" or (
      openReqs == last.openBefore
      and closedReqs == last.closedBefore
      and liveSession == 0
      and visibleAt == -1
    )

  // Rule 5: Messages from dead or previously quit sessions are never accepted.
  val oldSessionIgnored =
    (last.kind != "accepted" and last.kind != "visible_accepted") or not(last.wasDeadSession)

  // Rule 6: Closed or expired requests are never accepted and never re-open; accepting a click does not close a row.
  val noStaleApproval = and {
    last.kind != "accepted" or (not(last.wasClosedBefore) and now < last.reqUntil and closedReqs == last.closedBefore),
    IDS.forall(r => not((openReqs.get(r) > 0 or hiddenReqs.get(r) > 0) and closedReqs.contains(r))),
  }

  // Rule 7: No UI process remains live when idle (no open requests and main window closed).
  val exitWhenIdle =
    (hasOpen or mainOpen) or (liveSession == 0 and visibleAt == -1)

  // Rule 8: Opening or closing the main window never approves, denies, or closes any request.
  val mainDoesNotApprove =
    (last.kind != "main_open" and last.kind != "main_close") or (
      openReqs == last.openBefore and closedReqs == last.closedBefore
    )

  // Rule 9: While vault is locked, approve clicks are never accepted.
  val lockedBlocksApprove =
    last.kind != "accepted" or not(last.wasLocked and last.clickKind == "approve")

  val safety = and {
    visibleBeforeDeaf,
    deafBlocksClick,
    exactGenerationOnly,
    crashMeansNoAnswer,
    oldSessionIgnored,
    noStaleApproval,
    exitWhenIdle,
    mainDoesNotApprove,
    lockedBlocksApprove,
  }

  // --- Reachability checks (each must produce [violation] in TLC) ---
  val neverAccepted = last.kind != "accepted"
  val neverRejectedDeaf = last.kind != "rejected_deaf"
  val neverRejectedStaleGen = last.kind != "rejected_stale_gen"
  val neverRejectedDeadSession = last.kind != "rejected_dead_session"
  val neverRejectedLocked = last.kind != "rejected_locked"
  val neverDenyWhileLocked = not(last.kind == "accepted" and last.wasLocked and last.clickKind == "deny")
  val neverReshown = last.kind != "reshow_row"
  val neverApprovedAfterCrash = not(last.kind == "accepted" and everCrashed)
  val neverIdleExited = not(everIdleExited)
  val neverRespawnedAfterIdle = last.kind != "arrive_after_idle"
  val neverMainWhilePrompt = not(last.kind == "main_open" and hasOpen)
}
