package org.universalsoftware.keygate.model

/** What is on screen. */
sealed interface Screen {
    data class Welcome(val message: String?) : Screen
    data class Scan(val message: String?) : Screen
    data class Compare(val code: String?, val note: String?) : Screen
    data class Home(
        val headline: String,
        val vault: String,
        /** A request waits at the PC for the unlock. */
        val unlock: Boolean,
        val requests: List<Request>,
        /** What each of [requests] says. */
        val cards: List<Card>,
        /** The seconds each has left: apart, so that a second passing changes only those. */
        val left: List<Int>,
        val refusal: String?,
        val notifications: String,
        val problem: String?,
        /** The problem is a danger, not only a nuisance. */
        val danger: Boolean,
        val listChanged: Boolean,
        val busy: Boolean,
        val keysGone: Boolean,
    ) : Screen
    data class Approval(
        val request: Request,
        /** `null` once it has ended: there is nothing left to count. */
        val secondsLeft: Int?,
        val others: Boolean,
        /** What happened or is happening; `null` while it is being read. */
        val status: String?,
        /** Whether the choices are still to be had. */
        val open: Boolean,
        val canDeny: Boolean,
        val more: Int,
        /** Reported text, as it is shown. */
        val who: String,
        val server: String,
        val key: String,
        val command: String,
        val warning: Warning?,
        val covers: String?,
        /** Top to bottom; none while an answer is being made. */
        val buttons: List<Act>,
        /** The heading once it has ended; `status` says the rest. */
        val ended: String?,
    ) : Screen
    /** `list`: what `lines` say, which is what the button takes. `seen`: the last of them was on the screen. */
    data class Keys(
        val list: String,
        val lines: List<String>,
        val first: Boolean,
        val message: String?,
        val seen: Boolean = false,
    ) : Screen
    data class Remove(val message: String?) : Screen
    data object About : Screen
}

private class Pairing0(val invite: Invite, val approval: ByteArray, val until: Long) {
    var asking = false
    var next = 0L
}

private class Open(var request: Request, var until: Long, val elsewhere: Boolean) {
    var ended: String? = null
    var others = false
    var status: String? = null
    /** Nothing more can be chosen. */
    var closed = false
    var busy = false
    /** Set while the fingerprint is asked for: nothing has been sent yet. */
    var finger: Finger? = null
}

/**
 * The screens and what the buttons do, with no Android in it. Every method is called on the main thread; `io` runs the
 * calls that block and `main` brings their results back.
 */
class Model(
    private val pc: Pc,
    private val keys: Keys,
    private val store: Store,
    private val clock: Clock,
    private val push: Push,
    private val phoneName: String,
    private val io: Runner,
    private val main: Runner,
) {
    var changed: () -> Unit = {}
    /** Every answer of the PC, for the notification to follow it. `null`: the pairing was removed. */
    var heard: (Snapshot?) -> Unit = {}
    var screen: Screen = Screen.Welcome(null)
        private set
    private val guard = TapGuard(clock::now)
    private var pairing: Pairing0? = null
    private var open: Open? = null
    private var snapshot: Snapshot? = null
    private var fetched = 0L
    /** When the unlock time of the last answer ends, as a time of day. */
    private var until: String? = null
    private var problem: String? = null
    private var danger = false
    private var fetching = false
    private var again = false
    /** Whether the approval key was found to be gone; looked at when the app comes to the front. */
    private var gone = false
    /** A notification was tapped: show the first request that waits, once it is fetched. */
    private var tapped = false
    /** Counts pairings and removals, so that a late answer of an earlier one is dropped. */
    private var epoch = 0

    init {
        if (store.pairing != null) {
            gone = !keys.usable()
            home()
        }
    }

    private fun show(next: Screen) {
        if (next == screen) return
        screen = next
        changed()
    }

    /** Buttons appear under the finger: taps do not count for a moment. */
    fun shown() = guard.changed()

    private fun <T> call(work: () -> T, done: (Result<T>) -> Unit) {
        val asked = epoch
        io.run {
            val result = runCatching(work)
            main.run { if (asked == epoch) done(result) }
        }
    }

    private fun words(error: Throwable): String = when (error) {
        is PcException -> Texts.trouble(error.trouble)
        is KeysRefused, is IllegalArgumentException -> error.message ?: "That did not work."
        else -> "That did not work (${error.javaClass.simpleName})."
    }

    // --- Pairing ---

    fun startScan() {
        if (store.pairing == null) show(Screen.Scan(null))
    }

    fun cameraDenied() {
        if (screen is Screen.Welcome) show(Screen.Welcome(NO_CAMERA))
    }

    fun cancelPairing() {
        epoch++
        pairing = null
        if (store.pairing == null) {
            keys.delete()
            show(Screen.Welcome(null))
        }
    }

    /** A text the camera read. */
    fun scanned(qr: String) {
        if (screen !is Screen.Scan || pairing != null) return
        val invite = try {
            pc.invite(qr)
        } catch (e: IllegalArgumentException) {
            return show(Screen.Scan(words(e)))
        }
        show(Screen.Compare(null, "Connecting to the PC…"))
        call({
            val made = keys.create()
            made to pc.pair(invite, made.approval, made.connection, phoneName)
        }) { result ->
            result.onSuccess { (made, code) ->
                pairing = Pairing0(invite, made.approval, clock.now() + PAIR_MS)
                show(Screen.Compare(code, made.note))
            }.onFailure {
                val denied = it is PcException && it.trouble == Trouble.REMOVED
                failedPairing(if (denied) CODE_REFUSED else words(it))
            }
        }
    }

    private fun failedPairing(why: String) {
        pairing = null
        keys.delete()
        show(Screen.Welcome(why))
    }

    private fun askPairing(waiting: Pairing0) {
        if (clock.now() >= waiting.until) return failedPairing("Not confirmed at the PC in time. Start again there.")
        if (waiting.asking || clock.now() < waiting.next) return
        waiting.asking = true
        call({ pc.pairStatus(waiting.invite) }) { result ->
            if (pairing !== waiting) return@call
            waiting.asking = false
            waiting.next = clock.now() + ASK_EVERY_MS
            result.onSuccess { id ->
                when {
                    id == null -> {}
                    id.isEmpty() -> failedPairing("Refused at the PC.")
                    else -> paired(waiting, id)
                }
            }.onFailure {
                // A connection may fail now and then; the deadline ends it. A denial says it is over.
                if (it is PcException && it.trouble == Trouble.REMOVED) failedPairing("The pairing ended. Start it again.")
            }
        }
    }

    private fun paired(waiting: Pairing0, id: ByteArray) {
        val invite = waiting.invite
        store.pairing = Pairing(id, invite.address, invite.port, invite.fingerprint, waiting.approval, endpoints = invite.endpoints)
        pairing = null
        snapshot = null
        gone = false
        push.register()
        home()
        refresh()
    }

    // --- Home ---

    private fun home() {
        open = null
        val now = snapshot
        val paired = store.pairing ?: return show(Screen.Welcome(null))
        val vault = when {
            now == null -> Texts.NOT_KNOWN
            now.unlockedSeconds == null -> Texts.VAULT_LOCKED
            clock.now() >= fetched + now.unlockedSeconds * 1000L -> Texts.UNLOCK_OVER
            else -> vaultOpen(now.missing)
        }
        val waiting = now?.requests.orEmpty().filter { left(it) > 0 }
        val unlock = waiting.isEmpty() && now?.unlockAsked?.let { clock.now() < fetched + it * 1000L } == true
        show(
            Screen.Home(
                headline = when {
                    unlock -> Texts.UNLOCK_TITLE
                    now != null -> Texts.waiting(waiting.size)
                    fetching -> "Asking the PC…"
                    else -> "Can’t check for requests"
                },
                vault = vault,
                unlock = unlock,
                requests = waiting,
                cards = elsewhere(waiting).let { there -> waiting.indices.map { Look.card(waiting[it], there[it]) } },
                left = waiting.map(::left),
                refusal = now?.refused?.let(Texts::refusal),
                notifications = push.status(),
                problem = if (gone) KEYS_GONE else problem,
                danger = gone || danger,
                listChanged = now != null && (now.changes.isNotEmpty() || paired.list.isEmpty()),
                busy = fetching,
                keysGone = gone,
            ),
        )
    }

    private fun vaultOpen(missing: Int): String {
        val lacking = when (missing) {
            0 -> ""
            1 -> " 1 key is not in it."
            else -> " $missing keys are not in it."
        }
        return "Unlocked until $until.$lacking"
    }

    /**
     * For each request: whether its server proved itself and is on the confirmed list, though not for this key. It only
     * chooses the words of the warning; either way the server is not named and no time is offered.
     */
    private fun elsewhere(requests: List<Request>): List<Boolean> {
        val unnamed = requests.any { it.server == null && it.fingerprint != null }
        val list = if (unnamed) store.pairing?.list.orEmpty() else ""
        val lines = if (list.isEmpty()) emptyList() else runCatching { pc.describe(list) }.getOrDefault(emptyList())
        return requests.map { request ->
            request.server == null && request.fingerprint != null &&
                lines.any { "→ server " in it && it.endsWith("(${request.fingerprint})") }
        }
    }

    private fun left(request: Request): Int =
        ((fetched + request.secondsLeft * 1000L - clock.now() + 999) / 1000).coerceIn(0, request.secondsLeft.toLong())
            .toInt()

    /** Asks the PC: when the app is opened, on a push and on the button. */
    fun refresh() {
        val paired = store.pairing ?: return
        if (fetching) {
            again = true
            return
        }
        fetching = true
        if (screen is Screen.Home) home()
        val asked = clock.now()
        call({ pc.fetch(paired) }) { result ->
            fetching = false
            result.onSuccess {
                snapshot = it
                fetched = asked
                until = it.unlockedSeconds?.let { seconds -> clock.timeOfDay(asked + seconds * 1000L) }
                problem = null
                danger = false
                if (it.endpoints.isNotEmpty()) {
                    val current = store.pairing
                    if (current != null && current.id.contentEquals(paired.id)) {
                        val merged = mergeEndpoints(it.endpoints, current.endpoints)
                        if (merged != current.endpoints) {
                            store.pairing = current.copy(
                                address = merged[0].host,
                                port = merged[0].port,
                                endpoints = merged,
                            )
                        }
                    }
                }
                heard(it)
            }.onFailure {
                problem = words(it)
                danger = it is PcException && it.trouble == Trouble.WRONG_CERTIFICATE
                snapshot = null
            }
            arrived(result.getOrNull())
            if (again) {
                again = false
                refresh()
            }
        }
    }

    private fun arrived(now: Snapshot?) {
        val wanted = tapped
        tapped = false
        // A tap goes on from a request that has ended, or from the passive About screen, to the one that waits now.
        if (wanted && now != null && (open?.closed == true || screen is Screen.About)) home()
        val reading = open
        when {
            reading != null -> if (now != null) follow(reading, now)
            screen is Screen.Home -> {
                home()
                if (now == null) return
                // The list comes first: without it no request passes the check.
                if (store.pairing?.list?.isEmpty() == true) showList()
                else if (wanted) now.requests.firstOrNull { left(it) > 0 }?.let { openRequest(it.id) }
            }
        }
    }

    /** A notification was tapped. A request that is being read stays, unless it has ended. */
    fun openWaiting() {
        tapped = true
    }

    /** What a new list says about the request being read. It is never replaced by another. */
    private fun follow(reading: Open, now: Snapshot) {
        if (!reading.closed && (!reading.busy || reading.finger != null)) {
            val same = now.requests.find { it.id.contentEquals(reading.request.id) }
            when {
                same == null -> close(reading, Ending(Texts.NOT_WAITING_TITLE, Texts.NOT_WAITING))
                same.handle != reading.request.handle || same.invalid != reading.request.invalid ->
                    close(reading, Ending("Changed on the PC", "The PC changed this request. Open it again from the start."))
                else -> reading.until = fetched + same.secondsLeft * 1000L
            }
        }
        approval(reading)
    }

    // --- A request ---

    fun openRequest(id: ByteArray) {
        val request = snapshot?.requests?.find { it.id.contentEquals(id) } ?: return
        if (open != null || screen !is Screen.Home) return
        val reading = Open(request, fetched + request.secondsLeft * 1000L, elsewhere(listOf(request))[0])
        open = reading
        guard.changed()
        approval(reading)
    }

    private fun approval(reading: Open) {
        if (open !== reading) return
        val request = reading.request
        val seconds = ((reading.until - clock.now() + 999) / 1000).coerceAtLeast(0).toInt()
        val more = snapshot?.requests.orEmpty().count { !it.id.contentEquals(request.id) && left(it) > 0 }
        show(
            Screen.Approval(
                request, seconds.takeUnless { reading.closed }, reading.others, reading.status,
                open = !reading.closed && !reading.busy && request.invalid == null,
                canDeny = !reading.closed && !reading.busy,
                more = more,
                who = Look.who(request),
                server = Look.server(request, reading.elsewhere),
                key = Texts.oneLine(request.key),
                command = Look.command(request),
                warning = Look.warning(request, reading.elsewhere),
                covers = Look.covers(request),
                buttons = when {
                    reading.closed -> Look.done
                    reading.busy -> emptyList()
                    else -> Look.buttons(request, reading.others)
                },
                ended = reading.ended,
            ),
        )
    }

    private fun close(reading: Open, why: Ending) {
        // Closed first: the callback of a prompt that is taken away finds nothing to do.
        reading.closed = true
        reading.ended = why.title
        reading.status = why.text
        reading.finger?.let {
            reading.finger = null
            reading.busy = false
            it.abandon()
        }
        guard.changed()
    }

    private fun mayAct(): Open? = open?.takeIf { !it.closed && !it.busy && clock.now() < it.until && guard.counts() }

    fun otherTimes() {
        val reading = mayAct() ?: return
        reading.others = true
        guard.changed()
        approval(reading)
    }

    fun approve(choice: Int, finger: Finger) {
        val reading = mayAct() ?: return
        val request = reading.request
        val paired = store.pairing ?: return
        if (request.invalid != null || choice !in request.choices) return
        val bytes = try {
            pc.signedBytes(request.handle, choice)
        } catch (e: IllegalArgumentException) {
            close(reading, Ending("Not signed", words(e)))
            return approval(reading)
        }
        reading.busy = true
        reading.finger = finger
        reading.status = "Waiting for your fingerprint…"
        approval(reading)
        val server = request.server?.let(Texts::oneLine) ?: "unknown server"
        val title = "${Texts.allow(choice)}: $server"
        val asked = epoch
        finger.sign(bytes, title, "Key ${Texts.oneLine(request.key)}") { signature ->
            if (asked != epoch || open !== reading || reading.closed) return@sign
            reading.finger = null
            when {
                signature == null -> {
                    gone = !keys.usable()
                    idle(reading, if (gone) KEYS_GONE else "No fingerprint, so nothing was signed.")
                }
                clock.now() >= reading.until -> {
                    reading.busy = false
                    close(reading, Ending("Time ran out", "The time ran out. Nothing was sent."))
                    approval(reading)
                }
                else -> answer(reading, choice) { pc.approve(paired, request.handle, choice, signature) }
            }
        }
    }

    private fun idle(reading: Open, why: String) {
        reading.busy = false
        reading.status = why
        guard.changed()
        approval(reading)
    }

    fun deny() {
        val reading = mayAct() ?: return
        val paired = store.pairing ?: return
        answer(reading, choice = null) { pc.deny(paired, reading.request.id) }
    }

    /** `choice`: what was approved; `null` for a denial. */
    private fun answer(reading: Open, choice: Int?, ask: () -> Outcome) {
        reading.busy = true
        reading.status = "Sending to the PC…"
        approval(reading)
        call(ask) { result ->
            if (open !== reading) return@call
            reading.busy = false
            val outcome = result.getOrNull()
            val server = reading.request.server?.let(Texts::oneLine) ?: "a server Keygate doesn’t know"
            val ending = result.fold(
                { Texts.outcome(it, choice != null, choice ?: 0, server) },
                { if (it is PcException) Texts.lost(it.trouble) else Ending(Texts.NOT_KNOWN_TITLE, words(it)) },
            )
            // keygate keeps a request it did not accept, so it can be answered again.
            if (outcome == Outcome.NOT_ACCEPTED) idle(reading, ending.text) else {
                close(reading, ending)
                approval(reading)
            }
            refresh()
        }
    }

    fun back() {
        when (screen) {
            is Screen.Approval -> if (open?.busy != true) {
                home()
                refresh()
            }
            is Screen.Scan, is Screen.Compare -> cancelPairing()
            is Screen.Keys, is Screen.Remove -> home()
            is Screen.About -> if (store.pairing != null) home() else show(Screen.Welcome(null))
            else -> {}
        }
    }

    val canGoBack: Boolean get() = screen !is Screen.Home && screen !is Screen.Welcome

    // --- keygate's list of keys and servers ---

    fun showList() {
        val now = snapshot ?: return
        val paired = store.pairing ?: return
        if (screen !is Screen.Home) return
        val first = paired.list.isEmpty()
        val lines = if (first) pc.describe(now.list) else now.changes
        show(Screen.Keys(now.list, lines, first, null))
    }

    /** The end of the list is on the screen: only now can it be taken. */
    fun listSeen() {
        val shown = screen as? Screen.Keys ?: return
        if (shown.seen) return
        guard.changed()
        show(shown.copy(seen = true))
    }

    /** Takes the list that is on screen, and no later one. */
    fun takeList(finger: Finger) {
        val shown = screen as? Screen.Keys ?: return
        val list = shown.list
        if (!shown.seen || !guard.counts()) return
        if (snapshot?.list != list) return home()
        val asked = epoch
        finger.confirm("Use this list of keys and servers") { yes ->
            val paired = store.pairing
            val now = screen as? Screen.Keys
            if (asked != epoch || paired == null || now == null) return@confirm
            if (!yes) return@confirm show(shown.copy(message = "Not taken."))
            if (snapshot?.list != list) return@confirm home()
            store.pairing = paired.copy(list = list)
            snapshot = null
            home()
            refresh()
        }
    }

    // --- Removing ---

    fun askRemove() {
        if (screen !is Screen.Home) return
        guard.changed()
        show(Screen.Remove(null))
    }

    fun openAbout() {
        if (screen !is Screen.Welcome && screen !is Screen.Home) return
        guard.changed()
        show(Screen.About)
    }

    fun remove() {
        if (screen !is Screen.Remove || !guard.counts()) return
        epoch++
        runCatching { push.forget() }
        heard(null)
        keys.delete()
        store.pairing = null
        snapshot = null
        problem = null
        danger = false
        fetching = false
        again = false
        open = null
        gone = false
        show(Screen.Welcome("Removed here. Remove the phone in Keygate on the PC too."))
    }

    /** Called a few times a second while the app is on screen. */
    fun tick() {
        pairing?.let(::askPairing)
        val reading = open
        when {
            reading != null -> {
                if (!reading.closed && !reading.busy && clock.now() >= reading.until) {
                    close(reading, Ending("Time ran out", "The time ran out. Nothing was signed."))
                }
                approval(reading)
            }
            screen is Screen.Home -> home()
        }
    }

    /** The app came to the front. */
    fun resumed() {
        guard.changed()
        if (store.pairing != null) {
            gone = !keys.usable()
            if (screen is Screen.Welcome || screen is Screen.Home) home()
            push.register()
            refresh()
        }
    }

    companion object {
        /** The scan's two minutes and the two to confirm at the PC. */
        private const val PAIR_MS = 240_000L
        private const val ASK_EVERY_MS = 1000L
        const val NO_CAMERA = "Keygate needs the camera to scan the code. Allow it in Android settings."

        /**
         * Merges freshly advertised endpoints with previously stored ones (up to 4), so a temporary VPN outage at home
         * never drops the phone's remote Tailscale/VPN/hostname route. When over 4, old RFC1918 LAN IPs are evicted first.
         */
        internal fun mergeEndpoints(fresh: List<Endpoint>, old: List<Endpoint>): List<Endpoint> {
            val out = ArrayList<Endpoint>(4)
            for (ep in fresh) {
                if (ep !in out && out.size < 4) out.add(ep)
            }
            val remaining = old.filter { it !in out }
            val (oldLan, oldRemote) = remaining.partition { isRfc1918(it.host) }
            for (ep in oldRemote + oldLan) {
                if (out.size >= 4) break
                out.add(ep)
            }
            return out
        }

        private fun isRfc1918(host: String): Boolean {
            val parts = host.split('.')
            if (parts.size != 4) return false
            val a = parts[0].toIntOrNull() ?: return false
            val b = parts[1].toIntOrNull() ?: return false
            return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)
        }
        const val CODE_REFUSED = "The PC did not take this code. It may be old: press \"Pair a phone\" again."
        const val KEYS_GONE =
            "This phone's approval key is gone or no longer works (a fingerprint was added or removed). " +
                "Unpair, then pair again."
    }
}
