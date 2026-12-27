package org.universalsoftware.keygate.model

/**
 * What a push leads to: fetch at once, then say what was found. The push itself is not looked at, as anyone with the
 * sender's credential on the PC can send one.
 */
fun onPush(pc: Pc, pairing: Pairing?): Notice {
    if (pairing == null) return Notice.None
    val snapshot = runCatching { pc.fetch(pairing) }.getOrNull()
    return Notice.of(snapshot)
}
