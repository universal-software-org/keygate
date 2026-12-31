package org.universalsoftware.keygate.model

/** How much a button stands out. One screen has one `MAIN` button: the coloured one. */
enum class Tone { MAIN, SECOND, PLAIN }

sealed interface Press {
    data class Allow(val choice: Int) : Press
    data object OtherTimes : Press
    data object Deny : Press
    data object Done : Press
}

data class Act(val press: Press, val label: String, val tone: Tone)

/** The red box. */
data class Warning(val title: String, val text: String)

/** A waiting request on the home screen. */
data class Card(val title: String, val detail: String)

/** What became of a request: a heading and what is known. */
data class Ending(val title: String, val text: String)

/** What the screens say about a request. `elsewhere`: its server is on the list, but not for its key. */
object Look {
    private const val ADVICE = "Deny it unless you expected exactly this login."

    fun warning(request: Request, elsewhere: Boolean): Warning? = when {
        request.invalid != null ->
            Warning("Did not pass the check", "${Texts.oneLine(request.invalid)} It can only be denied.")
        request.server != null -> null
        elsewhere -> Warning("Not the server for this key", "This server is on your list, but not for this key. $ADVICE")
        request.fingerprint == null -> Warning("Unknown server", "This server did not prove who it is. $ADVICE")
        else -> Warning("Unknown server", "This server is not on your list. $ADVICE")
    }

    fun server(request: Request, elsewhere: Boolean): String = request.server?.let(Texts::oneLine)
        ?: if (elsewhere) "a server this key is not for" else "a server Keygate doesn’t know"

    /** The session chose this name itself. The end of a long one is kept: it holds the session's key. */
    fun who(request: Request): String =
        request.session?.let { Texts.cut(Texts.oneLine(it)) } ?: "An unknown program"

    fun command(request: Request): String = Texts.oneLine(request.command, " ⏎ ").ifEmpty { "(none)" }

    /**
     * The buttons of a request that can still be answered. A time is offered only for a server that is the key's: for
     * any other, and for a request that did not pass the check, Deny is the coloured button. The other times come above
     * the buttons that were there, so that none of those moves.
     */
    fun buttons(request: Request, others: Boolean): List<Act> {
        fun allow(choice: Int, tone: Tone) = Act(Press.Allow(choice), Texts.allow(choice), tone)
        fun deny(tone: Tone) = Act(Press.Deny, "Deny", tone)
        if (request.invalid != null) return listOf(deny(Tone.MAIN))
        if (request.server == null) return listOf(deny(Tone.MAIN), allow(0, Tone.PLAIN))
        val window = request.window?.takeIf { it in request.choices }
            ?: return listOf(allow(0, Tone.MAIN), deny(Tone.PLAIN))
        val more =
            if (others) request.choices.filter { it != 0 && it != window }.map { allow(it, Tone.PLAIN) }
            else listOf(Act(Press.OtherTimes, "Other times", Tone.PLAIN))
        val there = listOf(allow(window, Tone.MAIN), allow(0, Tone.SECOND))
        return if (others) more + there + deny(Tone.PLAIN) else there + more + deny(Tone.PLAIN)
    }

    /** What a time is for, where one is offered. */
    fun covers(request: Request): String? = (if (request.shared) COVERS_SHARED else COVERS)
        .takeIf { buttons(request, false).any { it.press == Press.OtherTimes } }

    private const val COVERS =
        "Allowing for a time covers every login by this session to this server with this key."
    private const val COVERS_SHARED = "This key is shared: allowing for a time covers every session on your PC that " +
        "logs in to this server with this key."

    val done = listOf(Act(Press.Done, "Done", Tone.MAIN))

    fun card(request: Request, elsewhere: Boolean): Card {
        if (request.invalid != null) return Card("A request that did not pass the check", "It can only be denied")
        val title = request.server?.let(Texts::oneLine)
            ?: if (elsewhere) "Not the server for this key" else "Unknown server"
        return Card(title, "${who(request)} · key ${Texts.oneLine(request.key)}")
    }
}
