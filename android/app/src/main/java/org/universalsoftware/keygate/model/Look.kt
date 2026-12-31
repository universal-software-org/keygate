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
