package org.universalsoftware.keygate.model

/** The words of the screens. Short, and never more certain than what is known. */
object Texts {
    const val UNLOCK_TITLE = "Unlock Keygate on the PC"
    const val UNLOCK_DETAIL =
        "A request waits there. It cannot be allowed until Keygate is unlocked with Windows Hello."
    const val VAULT_LOCKED = "Locked. Nothing can be allowed until you unlock Keygate on the PC."
    const val UNLOCK_OVER = "The unlock time is over."
    const val NOT_KNOWN = "The PC has not answered yet."
    /** All that is known when a request ends without this phone's doing: it may still wait at the PC. */
    const val NOT_WAITING = 
        "This phone can’t answer it any more: it was answered elsewhere, ran out, or Keygate was locked."

    fun duration(seconds: Int): String = when {
        seconds == 0 -> "Once"
        seconds % 3600 == 0 -> "${seconds / 3600} " + if (seconds == 3600) "hour" else "hours"
        else -> "${seconds / 60} min"
    }

    /** The words of a button and of the fingerprint's title. */
    fun allow(choice: Int): String = if (choice == 0) "Allow once" else "Allow for ${duration(choice)}"

    fun more(count: Int): String = if (count == 1) "1 more request waits." else "$count more requests wait."

    fun waiting(count: Int): String = when (count) {
        0 -> "No requests"
        1 -> "1 request waits"
        else -> "$count requests wait"
    }

    /**
     * Text that a program or the PC chose, as one line: nothing that reorders or hides, no run of spaces to push
     * other words out of sight and no tower of marks over the lines around it. `breaks`: what a line break becomes.
     */
    fun oneLine(text: String, breaks: String = " "): String {
        val out = StringBuilder()
        var space = false
        var broken = false
        var marks = 0
        for (c in text.codePoints().toArray()) {
            val type = Character.getType(c).toByte()
            when {
                c == '\n'.code || c == '\r'.code || c == 0x85 || c == 0x2028 || c == 0x2029 -> broken = true
                c == '\t'.code || type == Character.SPACE_SEPARATOR -> space = true
                type == Character.CONTROL || type == Character.FORMAT || type == Character.SURROGATE ||
                    type == Character.PRIVATE_USE || type == Character.UNASSIGNED -> {}
                else -> {
                    val mark = type == Character.NON_SPACING_MARK || type == Character.ENCLOSING_MARK
                    marks = if (mark && !space && !broken) marks + 1 else 0
                    if (marks > MARKS) continue
                    if (out.isNotEmpty() && (broken || space)) out.append(if (broken) breaks else " ")
                    space = false
                    broken = false
                    out.appendCodePoint(c)
                }
            }
        }
        return out.toString()
    }

    /** The start and the end of a text that is too long. */
    fun cut(text: String, head: Int = 24, tail: Int = 11): String {
        val length = text.codePointCount(0, text.length)
        if (length <= head + tail + 8) return text
        return text.substring(0, text.offsetByCodePoints(0, head)) + "…" +
            text.substring(text.offsetByCodePoints(text.length, -tail))
    }

    private const val MARKS = 2

    fun trouble(trouble: Trouble): String = when (trouble) {
        Trouble.UNREACHABLE ->
            "PC not reachable. Is your network or VPN (such as Tailscale) on here and on the PC, and the PC awake? " +
                "The pairing may also have been removed on the PC."
        Trouble.WRONG_CERTIFICATE ->
            "This is not the PC you paired with, so nothing was sent. If you paired the PC again, unpair here and " +
                "pair again. If you did not, do not pair: something may be in between."
        Trouble.REMOVED -> "The PC does not know this phone. The pairing was removed there. Unpair here and pair again."
        Trouble.UNREADABLE -> "The PC sent something this app cannot read."
    }

    /**
     * `approving`: what the user did. "Refused" says only that the PC no longer has the request and signed nothing for
     * it: it may have been denied, or withdrawn because the vault locked. `choice` and `server` are what was sent.
     */
    fun outcome(outcome: Outcome, approving: Boolean, choice: Int, server: String): Ending = when (outcome) {
        Outcome.SIGNED -> Ending("Signed", "The PC signed the login to $server. ${allowed(choice)}")
        Outcome.REFUSED ->
            if (approving) Ending(NOT_WAITING_TITLE, "$NOT_WAITING Your answer signed nothing.")
            else Ending("Denial sent", "Your denial was sent. The PC signed nothing for this request.")
        Outcome.GONE -> Ending(NOT_WAITING_TITLE, "$NOT_WAITING Your answer did nothing.")
        Outcome.NOT_ACCEPTED ->
            Ending("Not accepted", "Not accepted by Keygate. Nothing was signed, and the request still waits.")
        Outcome.NO_ANSWER -> Ending(NOT_KNOWN_TITLE, UNKNOWN)
    }

    private fun allowed(choice: Int) = if (choice == 0) "Allowed once." else "Allowed for ${duration(choice)}."

    const val UNKNOWN = "The PC did not answer, so it may or may not have signed. Look at History on the PC."
    const val NOT_WAITING_TITLE = "No longer open"
    const val NOT_KNOWN_TITLE = "No answer from the PC"

    /** An answer was sent, or may have been, and the connection broke. */
    fun lost(trouble: Trouble): Ending = Ending(
        NOT_KNOWN_TITLE,
        if (trouble == Trouble.UNREACHABLE) "$UNKNOWN ${trouble(trouble)}" else trouble(trouble),
    )

    fun refusal(refused: Refusal): String {
        val why = if (refused.locked) "Keygate and the screen were locked"
        else "this key is not ready for the phone. Refresh Keygate on the PC"
        return "Refused ${ago(refused.secondsAgo)}: a request for ${refused.key}, because $why."
    }

    private fun ago(seconds: Int): String = when {
        seconds < 60 -> "just now"
        seconds < 3600 -> "${seconds / 60} min ago"
        else -> "${seconds / 3600} h ago"
    }
}
