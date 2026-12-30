package org.universalsoftware.keygate.model

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

data class Endpoint(val host: String, val port: Int)

/** What the app keeps of its pairing. `list`: keygate's keys and servers as the user confirmed them, empty before. */
data class Pairing(
    val id: ByteArray,
    val address: String,
    val port: Int,
    val fingerprint: ByteArray,
    val approval: ByteArray,
    val list: String = "",
    val endpoints: List<Endpoint> = listOf(Endpoint(address, port)),
)

/** What the QR code says. */
data class Invite(
    val qr: String,
    val address: String,
    val port: Int,
    val fingerprint: ByteArray,
    val endpoints: List<Endpoint> = listOf(Endpoint(address, port)),
)

/** A waiting request as Rust judged it. `invalid`: why it may not be approved; the fields after it are then empty. */
data class Request(
    val id: ByteArray,
    val secondsLeft: Int,
    val invalid: String? = null,
    val handle: Long = 0,
    val server: String? = null,
    val fingerprint: String? = null,
    val key: String = "",
    val session: String? = null,
    val command: String = "",
    val choices: List<Int> = emptyList(),
    val window: Int? = null,
    /** A time allowed covers every session on the PC, not only the one that asked. */
    val shared: Boolean = false,
) {
    val name: String get() = Base64.getEncoder().encodeToString(id)
}

data class Refusal(val key: String, val locked: Boolean, val secondsAgo: Int)

/** One answer to `list`. */
data class Snapshot(
    val unlockedSeconds: Int?,
    val missing: Int,
    val requests: List<Request>,
    val refused: Refusal?,
    val list: String,
    val changes: List<String>,
    /** A request waits at the PC for the unlock: the seconds that is still so. */
    val unlockAsked: Int? = null,
    /** Refreshed endpoints advertised by the bridge on this authenticated fetch. */
    val endpoints: List<Endpoint> = emptyList(),
) {
    companion object {
        fun parse(text: String): Snapshot {
            val json = JSONObject(text)
            val refused = json.optJSONObject("refused")
            val eps = json.optJSONArray("endpoints")?.objects()?.mapNotNull { obj ->
                val host = obj.optString("host", "")
                val port = obj.optInt("port", 0)
                if (host.isNotEmpty() && port in 1..65535) Endpoint(host, port) else null
            } ?: emptyList()
            return Snapshot(
                json.intOrNull("unlocked_seconds"),
                json.getInt("missing"),
                json.getJSONArray("requests").objects().map(::request),
                refused?.let { Refusal(it.getString("key"), it.getBoolean("locked"), it.getInt("seconds_ago")) },
                json.getString("list"),
                json.getJSONArray("changes").strings(),
                json.intOrNull("unlock_seconds"),
                eps,
            )
        }

        private fun request(json: JSONObject): Request {
            val id = Base64.getDecoder().decode(json.getString("id"))
            val left = json.getInt("seconds_left")
            json.stringOrNull("invalid")?.let { return Request(id, left, invalid = it) }
            val choices = json.getJSONArray("choices")
            return Request(
                id, left,
                handle = json.getLong("handle"),
                server = json.stringOrNull("server"),
                fingerprint = json.stringOrNull("fingerprint"),
                key = json.getString("key"),
                session = json.stringOrNull("session"),
                command = json.getString("command"),
                choices = List(choices.length()) { choices.getInt(it) },
                window = json.intOrNull("window"),
                shared = json.optBoolean("shared", false),
            )
        }
    }
}

fun JSONObject.stringOrNull(name: String): String? = if (isNull(name)) null else getString(name)

fun JSONObject.intOrNull(name: String): Int? = if (isNull(name)) null else getInt(name)

fun JSONArray.objects(): List<JSONObject> = List(length()) { getJSONObject(it) }

fun JSONArray.strings(): List<String> = List(length()) { getString(it) }

/** What became of an approval or a denial. Only `SIGNED` means that anything was signed. */
enum class Outcome { SIGNED, REFUSED, GONE, NOT_ACCEPTED, NO_ANSWER }

/** Why the PC could not be asked. */
enum class Trouble { UNREACHABLE, WRONG_CERTIFICATE, REMOVED, UNREADABLE }

class PcException(val trouble: Trouble, cause: Throwable? = null) : Exception(trouble.name, cause)
