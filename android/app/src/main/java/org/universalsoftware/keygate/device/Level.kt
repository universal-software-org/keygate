package org.universalsoftware.keygate.device

import org.universalsoftware.keygate.model.KeysRefused

/** `KeyProperties.SECURITY_LEVEL_*`: which of them are secure hardware. */
object Level {
    private const val TRUSTED_ENVIRONMENT = 1
    private const val STRONGBOX = 2
    private const val UNKNOWN_SECURE = -2

    fun secure(level: Int): Boolean = level == TRUSTED_ENVIRONMENT || level == STRONGBOX || level == UNKNOWN_SECURE

    /**
     * Whether an approval key may be paired: it is in secure hardware, which also asks for the fingerprint itself
     * (`enforced`). A debug build takes any key, for the emulator, and gets the words to show about it.
     */
    fun judge(level: Int, enforced: Boolean, debug: Boolean): String? {
        if (secure(level) && enforced) return null
        if (!debug) throw KeysRefused("This phone has no secure hardware for the approval key, so it cannot be paired.")
        return "DEBUG BUILD: the approval key is a software key, not in secure hardware."
    }
}
