package org.universalsoftware.keygate.model

import org.universalsoftware.keygate.Core

/** Thin Kotlin delegate to shared Rust copy and sanitization (`crates/keygate-app/src/texts.rs`). */
object Texts {
    const val UNLOCK_TITLE = "Unlock Keygate on the PC"
    const val UNLOCK_DETAIL =
        "A request waits there. It cannot be allowed until Keygate is unlocked with Windows Hello."
    const val UNLOCK_DETAIL_WARM =
        "A request waits there. Unlock Keygate here with your fingerprint or on the PC with Windows Hello."

    fun duration(seconds: Int): String = Core.durationText(seconds)

    fun more(count: Int): String = Core.moreText(count)

    fun oneLine(text: String, breaks: String = " "): String = Core.oneLine(text, breaks)
}
