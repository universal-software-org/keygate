package org.universalsoftware.keygate.device

import android.annotation.SuppressLint
import android.content.Context
import org.universalsoftware.keygate.model.Pairing
import org.universalsoftware.keygate.model.Store
import java.util.Base64

/** The pairing, in the app's private preferences, which are in no backup. Nothing in it is a secret. */
class DeviceStore(context: Context) : Store {
    private val preferences = context.getSharedPreferences("pairing", Context.MODE_PRIVATE)

    override var pairing: Pairing?
        get() {
            val id = bytes("id") ?: return null
            return Pairing(
                id,
                preferences.getString("address", null) ?: return null,
                preferences.getInt("port", 0),
                bytes("fingerprint") ?: return null,
                bytes("approval") ?: return null,
                preferences.getString("list", "").orEmpty(),
            )
        }
        // Written before anything goes on: a pairing that is confirmed must not be lost.
        @SuppressLint("ApplySharedPref")
        set(value) {
            val edit = preferences.edit().clear()
            if (value != null) {
                edit.putString("id", encode(value.id))
                    .putString("address", value.address)
                    .putInt("port", value.port)
                    .putString("fingerprint", encode(value.fingerprint))
                    .putString("approval", encode(value.approval))
                    .putString("list", value.list)
            }
            edit.commit()
        }

    private fun bytes(name: String): ByteArray? = preferences.getString(name, null)?.let(Base64.getDecoder()::decode)

    private fun encode(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
}
