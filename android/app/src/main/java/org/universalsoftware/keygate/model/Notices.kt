package org.universalsoftware.keygate.model

/** What a push leads to, once the app has looked for itself. The push says nothing that is believed. */
sealed interface Notice {
    /** Nothing waits: nothing is shown, and an old notice goes. */
    data object None : Notice

    /** `secondsLeft`: until the last of them is refused. `title` and `detail` are for an unlocked screen only. */
    data class Waiting(val title: String, val detail: String, val secondsLeft: Int) : Notice

    /** The fetch did not work. */
    data object Unknown : Notice

    data class Refused(val detail: String) : Notice

    /** A request waits at the PC for the unlock. Nothing about it is known. */
    data class Unlock(val secondsLeft: Int) : Notice

    /**
     * Whether a push leads to this being shown. A `quiet` one says that something ended: it changes or takes away the
     * notification that is `up`, and never brings one back.
     */
    fun shownAfter(quiet: Boolean, up: Boolean): Boolean = !quiet || (up && this != Unknown)

    /** Whether the notification with this title is to be changed by what the app, in front, has just been told. */
    fun outdates(title: String?): Boolean = this == None || (title == Texts.UNLOCK_TITLE && this !is Unlock)

    companion object {
        /** A refusal older than this is not news. The bridge's push for one is sent at once. */
        const val FRESH_S = 180

        fun of(snapshot: Snapshot?): Notice {
            if (snapshot == null) return Unknown
            val waiting = snapshot.requests.filter { it.secondsLeft > 0 }
            if (waiting.isNotEmpty()) {
                val last = waiting.maxOf { it.secondsLeft }
                val one = waiting.singleOrNull()
                    ?: return Waiting("${waiting.size} requests wait", waiting.joinToString("\n") { line(it) }, last)
                if (one.invalid != null) return Waiting(WAITING, line(one), last)
                val key = Texts.oneLine(one.key)
                val server = one.server
                    ?: return Waiting(WAITING, "Not a server this phone knows for key $key · tap to decide", last)
                return Waiting("Login to ${Texts.oneLine(server)}?", "Key $key · tap to decide", last)
            }
            snapshot.unlockAsked?.takeIf { it > 0 }?.let { return Unlock(it) }
            val refused = snapshot.refused?.takeIf { it.secondsAgo < FRESH_S }
            return refused?.let { Refused(Texts.refusal(it)) } ?: None
        }

        const val WAITING = "A request is waiting"

        private fun line(request: Request): String =
            if (request.invalid != null) "A request that did not pass the check"
            else "${request.server?.let(Texts::oneLine) ?: "Unknown server"} · key ${Texts.oneLine(request.key)}"
    }
}

/** The texts of a notification. `lockScreen`: the only words a locked phone may show. */
data class NoticeText(val title: String, val detail: String?, val lockScreen: String, val timeoutMs: Long) {
    companion object {
        private const val ROW_MS = 100_000L
        private const val REFUSAL_MS = 600_000L

        /** `locked`: the screen is locked now, so the notification must not even carry the details. */
        fun of(notice: Notice, locked: Boolean): NoticeText? = when (notice) {
            Notice.None -> null
            is Notice.Unlock -> NoticeText(Texts.UNLOCK_TITLE, null, Texts.UNLOCK_TITLE, notice.secondsLeft * 1000L)
            Notice.Unknown -> NoticeText("Something is waiting on your PC", null, "Something is waiting on your PC", ROW_MS)
            is Notice.Waiting -> NoticeText(
                if (locked) Notice.WAITING else notice.title, notice.detail.takeUnless { locked }, Notice.WAITING,
                notice.secondsLeft * 1000L,
            )
            is Notice.Refused -> NoticeText(
                "A request was refused", notice.detail.takeUnless { locked }, "A request was refused", REFUSAL_MS,
            )
        }
    }
}
