package org.universalsoftware.keygate.model

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

data class Endpoint(val host: String, val port: Int) {
    fun toJson(): JSONObject = JSONObject().put("host", host).put("port", port)

    companion object {
        fun fromJson(json: JSONObject): Endpoint = Endpoint(json.getString("host"), json.getInt("port"))
    }
}

/** What the app keeps of its pairing. `list`: keygate's keys and servers as the user confirmed them, empty before. */
data class Pairing(
    val id: ByteArray,
    val address: String,
    val port: Int,
    val fingerprint: ByteArray,
    val approval: ByteArray,
    val list: String = "",
    val endpoints: List<Endpoint> = listOf(Endpoint(address, port)),
) {
    override fun equals(other: Any?): Boolean =
        this === other || (
            other is Pairing &&
                id.contentEquals(other.id) &&
                address == other.address &&
                port == other.port &&
                fingerprint.contentEquals(other.fingerprint) &&
                approval.contentEquals(other.approval) &&
                list == other.list &&
                endpoints == other.endpoints
            )

    override fun hashCode(): Int {
        var r = id.contentHashCode()
        r = 31 * r + address.hashCode()
        r = 31 * r + port
        r = 31 * r + fingerprint.contentHashCode()
        r = 31 * r + approval.contentHashCode()
        r = 31 * r + list.hashCode()
        r = 31 * r + endpoints.hashCode()
        return r
    }

    fun toJson(): JSONObject = JSONObject()
        .put("id", b64(id))
        .put("address", address)
        .put("port", port)
        .put("fingerprint", b64(fingerprint))
        .put("approval", b64(approval))
        .put("list", list)
        .put("endpoints", JSONArray(endpoints.map { it.toJson() }))

    companion object {
        fun fromJson(json: JSONObject): Pairing = Pairing(
            unb64(json.getString("id")),
            json.getString("address"),
            json.getInt("port"),
            unb64(json.getString("fingerprint")),
            unb64(json.getString("approval")),
            json.optString("list", ""),
            json.optJSONArray("endpoints")?.objects()?.map(Endpoint::fromJson) ?: emptyList(),
        )
    }
}

/** What the QR code says. */
data class Invite(
    val qr: String,
    val address: String,
    val port: Int,
    val fingerprint: ByteArray,
    val endpoints: List<Endpoint> = listOf(Endpoint(address, port)),
) {
    override fun equals(other: Any?): Boolean =
        this === other || (
            other is Invite &&
                qr == other.qr &&
                address == other.address &&
                port == other.port &&
                fingerprint.contentEquals(other.fingerprint) &&
                endpoints == other.endpoints
            )

    override fun hashCode(): Int {
        var r = qr.hashCode()
        r = 31 * r + address.hashCode()
        r = 31 * r + port
        r = 31 * r + fingerprint.contentHashCode()
        r = 31 * r + endpoints.hashCode()
        return r
    }

    fun toJson(): JSONObject = JSONObject()
        .put("qr", qr)
        .put("address", address)
        .put("port", port)
        .put("fingerprint", b64(fingerprint))
        .put("endpoints", JSONArray(endpoints.map { it.toJson() }))

    companion object {
        fun fromJson(json: JSONObject): Invite = Invite(
            json.getString("qr"),
            json.getString("address"),
            json.getInt("port"),
            unb64(json.getString("fingerprint")),
            json.optJSONArray("endpoints")?.objects()?.map(Endpoint::fromJson) ?: emptyList(),
        )
    }
}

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
    val name: String get() = b64(id)

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is Request &&
                id.contentEquals(other.id) &&
                secondsLeft == other.secondsLeft &&
                invalid == other.invalid &&
                handle == other.handle &&
                server == other.server &&
                fingerprint == other.fingerprint &&
                key == other.key &&
                session == other.session &&
                command == other.command &&
                choices == other.choices &&
                window == other.window &&
                shared == other.shared
            )

    override fun hashCode(): Int {
        var r = id.contentHashCode()
        r = 31 * r + secondsLeft
        r = 31 * r + (invalid?.hashCode() ?: 0)
        r = 31 * r + handle.hashCode()
        r = 31 * r + (server?.hashCode() ?: 0)
        r = 31 * r + (fingerprint?.hashCode() ?: 0)
        r = 31 * r + key.hashCode()
        r = 31 * r + (session?.hashCode() ?: 0)
        r = 31 * r + command.hashCode()
        r = 31 * r + choices.hashCode()
        r = 31 * r + (window ?: 0)
        r = 31 * r + shared.hashCode()
        return r
    }

    fun toJson(): JSONObject = JSONObject()
        .put("id", b64(id))
        .put("secondsLeft", secondsLeft)
        .put("invalid", invalid ?: JSONObject.NULL)
        .put("handle", handle)
        .put("server", server ?: JSONObject.NULL)
        .put("fingerprint", fingerprint ?: JSONObject.NULL)
        .put("key", key)
        .put("session", session ?: JSONObject.NULL)
        .put("command", command)
        .put("choices", JSONArray(choices))
        .put("window", window ?: JSONObject.NULL)
        .put("shared", shared)

    companion object {
        fun fromModelJson(json: JSONObject): Request = Request(
            id = unb64(json.getString("id")),
            secondsLeft = json.getInt("secondsLeft"),
            invalid = json.stringOrNull("invalid"),
            handle = json.optLong("handle", 0),
            server = json.stringOrNull("server"),
            fingerprint = json.stringOrNull("fingerprint"),
            key = json.optString("key", ""),
            session = json.stringOrNull("session"),
            command = json.optString("command", ""),
            choices = json.optJSONArray("choices")?.let { a -> List(a.length()) { a.getInt(it) } } ?: emptyList(),
            window = json.intOrNull("window"),
            shared = json.optBoolean("shared", false),
        )
    }
}

data class Refusal(val key: String, val locked: Boolean, val secondsAgo: Int) {
    fun toJson(): JSONObject = JSONObject().put("key", key).put("locked", locked).put("secondsAgo", secondsAgo)

    companion object {
        fun fromModelJson(json: JSONObject): Refusal =
            Refusal(json.getString("key"), json.getBoolean("locked"), json.getInt("secondsAgo"))
    }
}

data class WarmOffer(
    val epoch: Long,
    val ciphertext: ByteArray,
    val hostP384Pub: ByteArray,
    val hostMlkemEk: ByteArray,
    val nonce: ByteArray,
    val secondsLeft: Int,
) {
    override fun equals(other: Any?): Boolean =
        this === other || (
            other is WarmOffer &&
                epoch == other.epoch &&
                ciphertext.contentEquals(other.ciphertext) &&
                hostP384Pub.contentEquals(other.hostP384Pub) &&
                hostMlkemEk.contentEquals(other.hostMlkemEk) &&
                nonce.contentEquals(other.nonce) &&
                secondsLeft == other.secondsLeft
            )

    override fun hashCode(): Int {
        var r = epoch.hashCode()
        r = 31 * r + ciphertext.contentHashCode()
        r = 31 * r + hostP384Pub.contentHashCode()
        r = 31 * r + hostMlkemEk.contentHashCode()
        r = 31 * r + nonce.contentHashCode()
        r = 31 * r + secondsLeft
        return r
    }

    fun toJson(): JSONObject = JSONObject()
        .put("epoch", epoch)
        .put("ciphertext", b64(ciphertext))
        .put("hostP384Pub", b64(hostP384Pub))
        .put("hostMlkemEk", b64(hostMlkemEk))
        .put("nonce", b64(nonce))
        .put("secondsLeft", secondsLeft)

    companion object {
        fun fromStateJson(json: JSONObject): WarmOffer = WarmOffer(
            json.getLong("epoch"),
            unb64(json.getString("ciphertext")),
            unb64(json.getString("host_p384_pub")),
            unb64(json.getString("host_mlkem_ek")),
            unb64(json.getString("nonce")),
            json.getInt("seconds_left"),
        )

        fun fromModelJson(json: JSONObject): WarmOffer = WarmOffer(
            json.getLong("epoch"),
            unb64(json.getString("ciphertext")),
            unb64(json.getString("hostP384Pub")),
            unb64(json.getString("hostMlkemEk")),
            unb64(json.getString("nonce")),
            json.getInt("secondsLeft"),
        )
    }
}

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
    /** Armed warm phone-unlock offer, when enabled and armed. */
    val warm: WarmOffer? = null,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("unlockedSeconds", unlockedSeconds ?: JSONObject.NULL)
        .put("missing", missing)
        .put("requests", JSONArray(requests.map { it.toJson() }))
        .put("refused", refused?.toJson() ?: JSONObject.NULL)
        .put("list", list)
        .put("changes", JSONArray(changes))
        .put("unlockAsked", unlockAsked ?: JSONObject.NULL)
        .put("endpoints", JSONArray(endpoints.map { it.toJson() }))
        .put("warm", warm?.toJson() ?: JSONObject.NULL)

    companion object {
        fun parse(text: String): Snapshot {
            val json = JSONObject(text)
            val refused = json.optJSONObject("refused")
            val eps = json.optJSONArray("endpoints")?.objects()?.mapNotNull { obj ->
                val host = obj.optString("host", "")
                val port = obj.optInt("port", 0)
                if (host.isNotEmpty() && port in 1..65535) Endpoint(host, port) else null
            } ?: emptyList()
            val warm = json.optJSONObject("warm")?.let(WarmOffer::fromStateJson)
            return Snapshot(
                json.intOrNull("unlocked_seconds"),
                json.getInt("missing"),
                json.getJSONArray("requests").objects().map(::request),
                refused?.let { Refusal(it.getString("key"), it.getBoolean("locked"), it.getInt("seconds_ago")) },
                json.getString("list"),
                json.getJSONArray("changes").strings(),
                json.intOrNull("unlock_seconds"),
                eps,
                warm,
            )
        }

        fun fromModelJson(json: JSONObject): Snapshot = Snapshot(
            json.intOrNull("unlockedSeconds"),
            json.optInt("missing", 0),
            json.optJSONArray("requests")?.objects()?.map(Request::fromModelJson) ?: emptyList(),
            json.optJSONObject("refused")?.let(Refusal::fromModelJson),
            json.optString("list", ""),
            json.optJSONArray("changes")?.strings() ?: emptyList(),
            json.intOrNull("unlockAsked"),
            json.optJSONArray("endpoints")?.objects()?.map(Endpoint::fromJson) ?: emptyList(),
            json.optJSONObject("warm")?.let(WarmOffer::fromModelJson),
        )

        private fun request(json: JSONObject): Request {
            val id = unb64(json.getString("id"))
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

fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

fun unb64(text: String): ByteArray = Base64.getDecoder().decode(text)

fun JSONObject.stringOrNull(name: String): String? = if (isNull(name)) null else getString(name)

fun JSONObject.intOrNull(name: String): Int? = if (isNull(name)) null else getInt(name)

fun JSONArray.objects(): List<JSONObject> = List(length()) { getJSONObject(it) }

fun JSONArray.strings(): List<String> = List(length()) { getString(it) }

/** What became of an approval or a denial. Only `SIGNED` means that anything was signed. */
enum class Outcome { SIGNED, REFUSED, GONE, NOT_ACCEPTED, NO_ANSWER }

/** Why the PC could not be asked. */
enum class Trouble { UNREACHABLE, WRONG_CERTIFICATE, REMOVED, UNREADABLE }

class PcException(val trouble: Trouble, cause: Throwable? = null) : Exception(trouble.name, cause)
