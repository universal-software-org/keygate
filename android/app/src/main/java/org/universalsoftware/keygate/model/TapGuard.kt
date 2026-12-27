package org.universalsoftware.keygate.model

/**
 * A tap that was meant for something else must not approve: as keygate's window on the PC, buttons do not count for half
 * a second after they appear or after what is under them changes.
 */
class TapGuard(private val now: () -> Long) {
    private var since = now()

    fun changed() {
        since = now()
    }

    fun counts(): Boolean = now() - since >= WAIT_MS

    companion object {
        const val WAIT_MS = 500L
    }
}
