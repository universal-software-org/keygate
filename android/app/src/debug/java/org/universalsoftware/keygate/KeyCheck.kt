package org.universalsoftware.keygate

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import java.security.KeyStore

/**
 * Debug builds only: makes the two keys as pairing does and reports what Android says about them and whether each signs
 * without a fingerprint. Only on an unpaired app, as it replaces the keys.
 * `adb shell am broadcast -n org.universalsoftware.keygate.debug/org.universalsoftware.keygate.KeyCheck`
 */
class KeyCheck : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as App
        if (intent.getBooleanExtra("kept", false)) {
            // With the keys that are there, as for a push while the phone is locked.
            resultData = "connection.signs=${signs { app.keys.connectionSign(BYTES) }}"
            return
        }
        if (intent.getBooleanExtra("left", false)) {
            // What "Remove this pairing" left behind.
            val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.aliases().toList()
            val pairing = context.getSharedPreferences("pairing", Context.MODE_PRIVATE).all.keys
            resultData = "keys=$keys pairing=$pairing"
            return
        }
        if (app.paired()) {
            resultData = "paired: remove the pairing first"
            return
        }
        resultData = try {
            app.keys.create()
            val found = app.keys.properties() + mapOf(
                "approval.signsWithoutFinger" to signs {
                    app.keys.approvalSignature().apply { update(BYTES) }.sign()
                },
                "connection.signs" to signs { app.keys.connectionSign(BYTES) },
            )
            found.entries.joinToString(" ") { "${it.key}=${it.value}" }
        } catch (e: Exception) {
            "failed: ${e.javaClass.simpleName}"
        }
    }

    private fun signs(sign: () -> Unit): Boolean = try {
        sign()
        true
    } catch (e: Exception) {
        false
    }

    private companion object {
        val BYTES = "keygate-key-check".toByteArray()
    }
}
