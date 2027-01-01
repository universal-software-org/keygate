package org.universalsoftware.keygate.model

import org.json.JSONArray
import org.json.JSONObject
import org.universalsoftware.keygate.Core

/** What is on screen. */
sealed interface Screen {
    data class Welcome(val message: String?) : Screen
    data class Scan(val message: String?) : Screen
    data class Compare(val code: String?, val note: String?) : Screen
    data class Home(
        val headline: String,
        val vault: String,
        val unlock: Boolean,
        val requests: List<Request>,
        val cards: List<Card>,
        val left: List<Int>,
        val refusal: String?,
        val notifications: String,
        val problem: String?,
        val danger: Boolean,
        val listChanged: Boolean,
        val busy: Boolean,
        val keysGone: Boolean,
        val warmSeconds: Int? = null,
        val vaultOpen: Boolean = false,
        val vaultBusy: Boolean = false,
    ) : Screen
    data class Approval(
        val request: Request,
        val secondsLeft: Int?,
        val others: Boolean,
        val status: String?,
        val open: Boolean,
        val canDeny: Boolean,
        val more: Int,
        val who: String,
        val server: String,
        val key: String,
        val command: String,
        val warning: Warning?,
        val covers: String?,
        val buttons: List<Act>,
        val ended: String?,
    ) : Screen
    data class Keys(
        val list: String,
        val lines: List<String>,
        val first: Boolean,
        val message: String?,
        val seen: Boolean = false,
    ) : Screen
    data class Remove(val message: String?) : Screen
    data object About : Screen
}

/**
 * Thin Kotlin effect runner over the shared Rust state machine (`crates/keygate-app/src/model.rs`).
 * Every method is called on the main thread; `io` runs blocking platform calls and `main` brings results back.
 */
class Model(
    private val pc: Pc,
    private val keys: Keys,
    private val store: Store,
    private val clock: Clock,
    private val push: Push,
    private val phoneName: String,
    private val io: Runner,
    private val main: Runner,
) {
    var changed: () -> Unit = {}
    var heard: (Snapshot?) -> Unit = {}
    var screen: Screen = Screen.Welcome(null)
        private set
    var canGoBack: Boolean = false
        private set

    private val handle: Long
    private var activeFinger: Finger? = null
    private var lastSnapshotList: String = ""

    init {
        val paired = store.pairing
        val initJson = JSONObject()
            .put("pairing", paired?.toJson() ?: JSONObject.NULL)
            .put("keysUsable", if (paired != null) keys.usable() else true)
            .put("notifications", push.status())
        handle = Core.modelNew(initJson.toString(), clock.now())
        applyStep(JSONObject(Core.modelScreen(handle)), notify = false)
    }

    private fun dispatch(event: JSONObject) {
        val step = JSONObject(Core.modelDispatch(handle, event.toString(), clock.now()))
        applyStep(step, notify = true)
    }

    private fun applyStep(step: JSONObject, notify: Boolean) {
        val next = parseScreen(step.getJSONObject("screen"))
        canGoBack = step.getBoolean("canGoBack")
        val didChange = next != screen
        screen = next
        if (notify && didChange) changed()
        val effects = step.optJSONArray("effects") ?: return
        for (effect in effects.objects()) {
            runEffect(effect)
        }
    }

    private fun runEffect(effect: JSONObject) {
        when (effect.getString("type")) {
            "delete_keys" -> keys.delete()
            "register_push" -> push.register()
            "forget_push" -> runCatching { push.forget() }
            "save_pairing" -> {
                store.pairing = effect.optJSONObject("pairing")?.let(Pairing::fromJson)
            }
            "heard_snapshot" -> {
                val snap = effect.optJSONObject("snapshot")?.let(Snapshot::fromModelJson)
                lastSnapshotList = snap?.list.orEmpty()
                heard(snap)
            }
            "abandon_finger" -> {
                val f = activeFinger
                activeFinger = null
                f?.abandon()
            }
            "create_and_pair" -> {
                val epoch = effect.getLong("epoch")
                val invite = Invite.fromJson(effect.getJSONObject("invite"))
                val allowWarm = effect.optBoolean("allowWarm", false)
                async({
                    val made = keys.create(withUnlock = allowWarm)
                    made to pc.pair(invite, made.approval, made.connection, phoneName, made.unlock)
                }) { result ->
                    val ev = JSONObject().put("type", "pair_done").put("epoch", epoch).put("invite", invite.toJson())
                    result.onSuccess { (made, code) ->
                        ev.put("approval", b64(made.approval)).put("code", code)
                            .put("note", made.note ?: JSONObject.NULL)
                    }.onFailure { putError(ev, it) }
                    dispatch(ev)
                }
            }
            "poll_pair_status" -> {
                val epoch = effect.getLong("epoch")
                val invite = Invite.fromJson(effect.getJSONObject("invite"))
                async({ pc.pairStatus(invite) }) { result ->
                    val ev = JSONObject().put("type", "pair_status_done").put("epoch", epoch)
                    result.onSuccess { id ->
                        ev.put("id", id?.let(::b64) ?: JSONObject.NULL).put("removed", false)
                    }.onFailure {
                        ev.put("error", errorWords(it))
                            .put("removed", it is PcException && it.trouble == Trouble.REMOVED)
                    }
                    dispatch(ev)
                }
            }
            "fetch" -> {
                val epoch = effect.getLong("epoch")
                val paired = Pairing.fromJson(effect.getJSONObject("pairing"))
                val askedMs = effect.getLong("askedMs")
                async({ pc.fetch(paired) }) { result ->
                    result.onSuccess { snap ->
                        lastSnapshotList = snap.list
                        val untilText = snap.unlockedSeconds?.let { clock.timeOfDay(askedMs + it * 1000L) }
                        val knownLines = describeSafe(paired.list)
                        val snapLines = if (paired.list.isEmpty()) describeSafe(snap.list) else emptyList()
                        dispatch(
                            JSONObject().put("type", "fetch_done")
                                .put("epoch", epoch)
                                .put("askedMs", askedMs)
                                .put("snapshot", snap.toJson())
                                .put("untilText", untilText ?: JSONObject.NULL)
                                .put("knownLines", JSONArray(knownLines))
                                .put("snapshotLines", JSONArray(snapLines))
                                .put("notifications", push.status()),
                        )
                    }.onFailure { err ->
                        val ev = JSONObject().put("type", "fetch_failed")
                            .put("epoch", epoch)
                            .put("notifications", push.status())
                        putError(ev, err)
                        dispatch(ev)
                    }
                }
            }
            "sign_approval" -> {
                val epoch = effect.getLong("epoch")
                val attempt = effect.getLong("attempt")
                val reqHandle = effect.getLong("handle")
                val choice = effect.getInt("choice")
                val title = effect.getString("title")
                val detail = effect.getString("detail")
                val finger = activeFinger ?: return
                val bytes = try {
                    pc.signedBytes(reqHandle, choice)
                } catch (e: IllegalArgumentException) {
                    activeFinger = null
                    dispatch(
                        JSONObject().put("type", "sign_bytes_failed")
                            .put("epoch", epoch).put("attempt", attempt).put("message", errorWords(e)),
                    )
                    return
                }
                finger.sign(bytes, title, detail) { sig ->
                    if (activeFinger === finger) activeFinger = null
                    dispatch(
                        JSONObject().put("type", "finger_done")
                            .put("epoch", epoch)
                            .put("attempt", attempt)
                            .put("signature", sig?.let(::b64) ?: JSONObject.NULL)
                            .put("keysUsable", if (sig == null) keys.usable() else true),
                    )
                }
            }
            "send_approve" -> {
                val epoch = effect.getLong("epoch")
                val attempt = effect.getLong("attempt")
                val paired = Pairing.fromJson(effect.getJSONObject("pairing"))
                val reqHandle = effect.getLong("handle")
                val choice = effect.getInt("choice")
                val sig = unb64(effect.getString("signature"))
                async({ pc.approve(paired, reqHandle, choice, sig) }) { result ->
                    dispatchAnswer(epoch, attempt, result)
                }
            }
            "send_deny" -> {
                val epoch = effect.getLong("epoch")
                val attempt = effect.getLong("attempt")
                val paired = Pairing.fromJson(effect.getJSONObject("pairing"))
                val reqId = unb64(effect.getString("requestId"))
                async({ pc.deny(paired, reqId) }) { result ->
                    dispatchAnswer(epoch, attempt, result)
                }
            }
            "confirm_list" -> {
                val epoch = effect.getLong("epoch")
                val attempt = effect.getLong("attempt")
                val list = effect.getString("list")
                val title = effect.getString("title")
                val finger = activeFinger ?: return
                finger.confirm(title) { yes ->
                    dispatch(
                        JSONObject().put("type", "confirm_list_done")
                            .put("epoch", epoch)
                            .put("attempt", attempt)
                            .put("list", list)
                            .put("yes", yes)
                            .put("notifications", push.status()),
                    )
                }
            }
            "decrypt_warm" -> {
                val epoch = effect.getLong("epoch")
                val attempt = effect.getLong("attempt")
                val paired = Pairing.fromJson(effect.getJSONObject("pairing"))
                val ciphertext = unb64(effect.getString("ciphertext"))
                val hostP384Pub = unb64(effect.getString("hostP384Pub"))
                val hostMlkemEk = unb64(effect.getString("hostMlkemEk"))
                val nonce = unb64(effect.getString("nonce"))
                val hours = effect.getInt("hours")
                val title = effect.getString("title")
                val detail = effect.getString("detail")
                val finger = activeFinger ?: return
                finger.decrypt(ciphertext, title, detail) { plain ->
                    if (activeFinger === finger) activeFinger = null
                    // Seal immediately and wipe plaintext S so it never enters JSON or String heap objects.
                    val sealedFrame = if (plain != null) {
                        try {
                            pc.sealWarmUnlock(paired, plain, nonce, hostP384Pub, hostMlkemEk, hours)
                        } catch (_: Exception) {
                            null
                        } finally {
                            plain.fill(0)
                        }
                    } else {
                        null
                    }
                    dispatch(
                        JSONObject().put("type", "warm_decrypt_done")
                            .put("epoch", epoch)
                            .put("attempt", attempt)
                            .put("sealedFrame", sealedFrame?.let(::b64) ?: JSONObject.NULL)
                            .put("keysUsable", if (plain == null) keys.usable() else true),
                    )
                }
            }
            "send_warm_unlock" -> {
                val epoch = effect.getLong("epoch")
                val attempt = effect.getLong("attempt")
                val paired = Pairing.fromJson(effect.getJSONObject("pairing"))
                val sealedFrame = unb64(effect.getString("sealedFrame"))
                async({ pc.sendWarmUnlock(paired, sealedFrame) }) { result ->
                    dispatchVaultAction(epoch, attempt, result)
                }
            }
            "send_lock_vault" -> {
                val epoch = effect.getLong("epoch")
                val attempt = effect.getLong("attempt")
                val paired = Pairing.fromJson(effect.getJSONObject("pairing"))
                async({ pc.lockVault(paired) }) { result ->
                    dispatchVaultAction(epoch, attempt, result)
                }
            }
        }
    }

    private fun dispatchVaultAction(epoch: Long, attempt: Long, result: Result<Unit>) {
        val ev = JSONObject().put("type", "vault_action_done")
            .put("epoch", epoch)
            .put("attempt", attempt)
            .put("notifications", push.status())
        result.onFailure { putError(ev, it) }
        dispatch(ev)
    }

    private fun dispatchAnswer(epoch: Long, attempt: Long, result: Result<Outcome>) {
        val ev = JSONObject().put("type", "answer_done")
            .put("epoch", epoch)
            .put("attempt", attempt)
            .put("notifications", push.status())
        result.onSuccess { ev.put("outcome", it.name) }.onFailure { putError(ev, it) }
        dispatch(ev)
    }

    private fun <T> async(work: () -> T, done: (Result<T>) -> Unit) {
        io.run {
            val result = runCatching(work)
            main.run { done(result) }
        }
    }

    private fun describeSafe(list: String): List<String> =
        if (list.isEmpty()) emptyList() else runCatching { pc.describe(list) }.getOrDefault(emptyList())

    private fun putError(ev: JSONObject, error: Throwable) {
        if (error is PcException) {
            ev.put("trouble", error.trouble.name)
        } else {
            ev.put("error", errorWords(error))
        }
    }

    private fun errorWords(error: Throwable): String = when (error) {
        is KeysRefused, is IllegalArgumentException -> error.message ?: "That did not work."
        else -> "That did not work (${error.javaClass.simpleName})."
    }

    // --- Public API (unchanged for MainActivity, App, and JVM tests) ---

    fun shown() = dispatch(JSONObject().put("type", "shown"))
    fun startScan(allowWarm: Boolean = false) =
        dispatch(JSONObject().put("type", "start_scan").put("allowWarm", allowWarm))
    fun warmUnlock(hours: Int, finger: Finger) {
        activeFinger = finger
        dispatch(JSONObject().put("type", "warm_unlock").put("hours", hours))
    }
    fun lockVault() = dispatch(JSONObject().put("type", "lock_vault"))
    fun cameraDenied() = dispatch(JSONObject().put("type", "camera_denied"))
    fun cancelPairing() = dispatch(JSONObject().put("type", "cancel_pairing"))

    fun scanned(qr: String) {
        val ev = JSONObject().put("type", "scanned")
        try {
            ev.put("invite", pc.invite(qr).toJson())
        } catch (e: IllegalArgumentException) {
            ev.put("error", errorWords(e))
        }
        dispatch(ev)
    }

    fun refresh() = dispatch(JSONObject().put("type", "refresh").put("notifications", push.status()))
    fun openWaiting() = dispatch(JSONObject().put("type", "open_waiting"))

    fun openRequest(id: ByteArray) {
        val knownLines = describeSafe(store.pairing?.list.orEmpty())
        dispatch(
            JSONObject().put("type", "open_request")
                .put("id", b64(id))
                .put("knownLines", JSONArray(knownLines)),
        )
    }

    fun otherTimes() = dispatch(JSONObject().put("type", "other_times"))

    fun approve(choice: Int, finger: Finger) {
        activeFinger = finger
        dispatch(JSONObject().put("type", "approve").put("choice", choice))
    }

    fun deny() = dispatch(JSONObject().put("type", "deny"))
    fun back() = dispatch(JSONObject().put("type", "back").put("notifications", push.status()))

    fun showList() {
        val snapLines = if (store.pairing?.list.isNullOrEmpty()) describeSafe(lastSnapshotList) else emptyList()
        dispatch(JSONObject().put("type", "show_list").put("snapshotLines", JSONArray(snapLines)))
    }

    fun listSeen() = dispatch(JSONObject().put("type", "list_seen"))

    fun takeList(finger: Finger) {
        activeFinger = finger
        dispatch(JSONObject().put("type", "take_list").put("notifications", push.status()))
    }

    fun askRemove() = dispatch(JSONObject().put("type", "ask_remove"))
    fun openAbout() = dispatch(JSONObject().put("type", "open_about"))
    fun remove() = dispatch(JSONObject().put("type", "remove"))

    fun tick() {
        val knownLines = describeSafe(store.pairing?.list.orEmpty())
        dispatch(
            JSONObject().put("type", "tick")
                .put("notifications", push.status())
                .put("knownLines", JSONArray(knownLines)),
        )
    }

    fun resumed() {
        val paired = store.pairing
        val knownLines = describeSafe(paired?.list.orEmpty())
        dispatch(
            JSONObject().put("type", "resumed")
                .put("pairing", paired?.toJson() ?: JSONObject.NULL)
                .put("keysUsable", if (paired != null) keys.usable() else true)
                .put("notifications", push.status())
                .put("knownLines", JSONArray(knownLines)),
        )
    }

    private fun parseScreen(json: JSONObject): Screen = when (json.getString("type")) {
        "welcome" -> Screen.Welcome(json.stringOrNull("message"))
        "scan" -> Screen.Scan(json.stringOrNull("message"))
        "compare" -> Screen.Compare(json.stringOrNull("code"), json.stringOrNull("note"))
        "home" -> Screen.Home(
            headline = json.getString("headline"),
            vault = json.getString("vault"),
            unlock = json.getBoolean("unlock"),
            requests = json.getJSONArray("requests").objects().map(Request::fromModelJson),
            cards = json.getJSONArray("cards").objects().map { Card(it.getString("title"), it.getString("detail")) },
            left = json.getJSONArray("left").let { a -> List(a.length()) { a.getInt(it) } },
            refusal = json.stringOrNull("refusal"),
            notifications = json.getString("notifications"),
            problem = json.stringOrNull("problem"),
            danger = json.getBoolean("danger"),
            listChanged = json.getBoolean("listChanged"),
            busy = json.getBoolean("busy"),
            keysGone = json.getBoolean("keysGone"),
            warmSeconds = json.intOrNull("warmSeconds"),
            vaultOpen = json.optBoolean("vaultOpen", false),
            vaultBusy = json.optBoolean("vaultBusy", false),
        )
        "approval" -> Screen.Approval(
            request = Request.fromModelJson(json.getJSONObject("request")),
            secondsLeft = json.intOrNull("secondsLeft"),
            others = json.getBoolean("others"),
            status = json.stringOrNull("status"),
            open = json.getBoolean("open"),
            canDeny = json.getBoolean("canDeny"),
            more = json.getInt("more"),
            who = json.getString("who"),
            server = json.getString("server"),
            key = json.getString("key"),
            command = json.getString("command"),
            warning = json.optJSONObject("warning")?.let { Warning(it.getString("title"), it.getString("text")) },
            covers = json.stringOrNull("covers"),
            buttons = json.getJSONArray("buttons").objects().map(::parseAct),
            ended = json.stringOrNull("ended"),
        )
        "keys" -> Screen.Keys(
            list = json.getString("list"),
            lines = json.getJSONArray("lines").strings(),
            first = json.getBoolean("first"),
            message = json.stringOrNull("message"),
            seen = json.getBoolean("seen"),
        )
        "remove" -> Screen.Remove(json.stringOrNull("message"))
        "about" -> Screen.About
        else -> Screen.Welcome(null)
    }

    private fun parseAct(json: JSONObject): Act {
        val p = json.getJSONObject("press")
        val press = when (p.getString("type")) {
            "allow" -> Press.Allow(p.getInt("choice"))
            "other_times" -> Press.OtherTimes
            "deny" -> Press.Deny
            else -> Press.Done
        }
        return Act(press, json.getString("label"), Tone.valueOf(json.getString("tone")))
    }

    companion object {
        const val NO_CAMERA = "Keygate needs the camera to scan the code. Allow it in Android settings."
        const val CODE_REFUSED = "The PC did not take this code. It may be old: press \"Pair a phone\" again."
        const val KEYS_GONE =
            "This phone's approval key is gone or no longer works (a fingerprint was added or removed). " +
                "Unpair, then pair again."

        internal fun mergeEndpoints(fresh: List<Endpoint>, old: List<Endpoint>): List<Endpoint> {
            val out = Core.mergeEndpoints(
                JSONArray(fresh.map { it.toJson() }).toString(),
                JSONArray(old.map { it.toJson() }).toString(),
            )
            return JSONArray(out).objects().map(Endpoint::fromJson)
        }
    }
}
