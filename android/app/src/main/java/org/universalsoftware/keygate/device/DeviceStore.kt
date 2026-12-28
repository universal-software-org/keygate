package org.universalsoftware.keygate.device

import android.annotation.SuppressLint
import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.universalsoftware.keygate.model.Endpoint
import org.universalsoftware.keygate.model.Pairing
import org.universalsoftware.keygate.model.Store
import java.util.Base64

/** The pairing, in the app's private preferences, which are in no backup. Nothing in it is a secret. */
class DeviceStore(context: Context) : Store {
    private val preferences = context.getSharedPreferences("pairing", Context.MODE_PRIVATE)

    override var pairing: Pairing?
        get() {
            val id = bytes("id") ?: return null
            val address = preferences.getString("address", null) ?: return null
            val port = preferences.getInt("port", 0)
            val endpoints = parseEndpoints(preferences.getString("endpoints", null))
                .ifEmpty { listOf(Endpoint(address, port)) }
            return Pairing(
                id,
                address,
                port,
                bytes("fingerprint") ?: return null,
                bytes("approval") ?: return null,
                preferences.getString("list", "").orEmpty(),
                endpoints,
            )
        }
        // Written before anything goes on: a pairing that is confirmed must not be lost.
        @SuppressLint("ApplySharedPref")
        set(value) {
            val edit = preferences.edit().clear()
            if (value != null) {
                val arr = JSONArray()
                for (ep in value.endpoints) {
                    arr.put(JSONObject().put("host", ep.host).put("port", ep.port))
                }
                edit.putString("id", encode(value.id))
                    .putString("address", value.address)
                    .putInt("port", value.port)
                    .putString("endpoints", arr.toString())
                    .putString("fingerprint", encode(value.fingerprint))
                    .putString("approval", encode(value.approval))
                    .putString("list", value.list)
            }
            edit.commit()
        }

    private fun parseEndpoints(raw: String?): List<Endpoint> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val obj = arr.optJSONObject(i) ?: return@mapNotNull null
                val host = obj.optString("host", "")
                val port = obj.optInt("port", 0)
                if (host.isNotEmpty() && port in 1..65535) Endpoint(host, port) else null
            }
        }.getOrDefault(emptyList())
    }

    private fun bytes(name: String): ByteArray? = preferences.getString(name, null)?.let(Base64.getDecoder()::decode)

    private fun encode(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
}
