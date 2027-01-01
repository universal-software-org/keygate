package org.universalsoftware.keygate

import org.universalsoftware.keygate.model.*

val ID = byteArrayOf(1, 2, 3)

fun request(
    id: Byte = 1,
    handle: Long = 7,
    seconds: Int = 100,
    window: Int? = 3600,
    server: String? = "github.com",
    invalid: String? = null,
    shared: Boolean = false,
) = Request(
    byteArrayOf(id), seconds, invalid, if (invalid == null) handle else 0, server, "SHA256:abc", "github",
    "claude [00000000]", "ssh.exe git@github.com",
    if (invalid != null) emptyList() else if (window == null) listOf(0) else listOf(0, 900, 3600, 14400, 28800, 72000),
    window,
    shared,
)

fun snapshot(
    vararg requests: Request,
    list: String = "LIST",
    changes: List<String> = emptyList(),
    refused: Refusal? = null,
    unlocked: Int? = 7200,
    unlockAsked: Int? = null,
) = Snapshot(unlocked, 0, requests.toList(), refused, list, changes, unlockAsked)

val PAIRED = Pairing(byteArrayOf(9), "127.0.0.1", 7390, byteArrayOf(8), byteArrayOf(7), "LIST")

class FakeTime : Clock {
    var ms = 1_000_000L
    override fun now() = ms
    override fun timeOfDay(at: Long) = "time($at)"
}

/** Calls wait until the test lets them run, unless `auto`. */
class Queue : Runner {
    var auto = true
    private val waiting = ArrayDeque<() -> Unit>()
    override fun run(block: () -> Unit) {
        if (auto) block() else waiting.addLast(block)
    }

    fun go() {
        while (waiting.isNotEmpty()) waiting.removeFirst()()
    }
}

class FakePc : Pc {
    var next: Snapshot = snapshot()
    var trouble: Trouble? = null
    var outcome = Outcome.SIGNED
    var answerTrouble: Trouble? = null
    var pairTrouble: Trouble? = null
    var status: ByteArray? = null
    var signTrouble: String? = null
    val approved = mutableListOf<Triple<Long, Int, String>>()
    val denied = mutableListOf<ByteArray>()
    val signedFor = mutableListOf<Pair<Long, Int>>()
    var fetches = 0
    var lastKnown: String? = null

    override fun invite(qr: String): Invite {
        require(qr.startsWith("keygate")) { "This is not a Keygate pairing code." }
        return Invite(qr, "127.0.0.1", 7390, byteArrayOf(8))
    }

    override fun pair(
        invite: Invite, approval: ByteArray, connection: ByteArray, name: String, unlock: ByteArray?,
    ): String {
        pairTrouble?.let { throw PcException(it) }
        return "ABCD-EFGH-JKLM"
    }

    override fun pairStatus(invite: Invite): ByteArray? {
        pairTrouble?.let { throw PcException(it) }
        return status
    }

    override fun fetch(pairing: Pairing): Snapshot {
        fetches++
        lastKnown = pairing.list
        trouble?.let { throw PcException(it) }
        return next
    }

    override fun approve(pairing: Pairing, handle: Long, choice: Int, signature: ByteArray): Outcome {
        approved.add(Triple(handle, choice, signature.decodeToString()))
        answerTrouble?.let { throw PcException(it) }
        return outcome
    }

    override fun deny(pairing: Pairing, id: ByteArray): Outcome {
        denied.add(id)
        answerTrouble?.let { throw PcException(it) }
        return outcome
    }

    override fun sendToken(pairing: Pairing, token: String) {}

    override fun signedBytes(handle: Long, choice: Int): ByteArray {
        signTrouble?.let { throw IllegalArgumentException(it) }
        signedFor.add(handle to choice)
        return "bytes $handle $choice".toByteArray()
    }

    /** What the list says in words; `null`: one line naming it. */
    var lines: List<String>? = null
    override fun describe(list: String) = lines ?: listOf("line of $list")
}

class FakeKeys : Keys {
    var made = 0
    var deleted = 0
    var works = true
    var refusal: String? = null
    var note: String? = null
    override fun create(withUnlock: Boolean): PublicKeys {
        refusal?.let { throw KeysRefused(it) }
        made++
        return PublicKeys(byteArrayOf(4, 1), byteArrayOf(4, 2), note, if (withUnlock) ByteArray(294) else null)
    }

    override fun usable() = works
    override fun delete() {
        deleted++
    }
}

/** The fingerprint is given when the test says so. */
class FakeFinger : Finger {
    var asked: String? = null
    var title: String? = null
    var detail: String? = null
    private var signing: ((ByteArray?) -> Unit)? = null
    private var bytes: ByteArray? = null
    private var confirming: ((Boolean) -> Unit)? = null

    override fun sign(bytes: ByteArray, title: String, detail: String, done: (ByteArray?) -> Unit) {
        this.bytes = bytes
        this.title = title
        this.detail = detail
        asked = bytes.decodeToString()
        signing = done
    }

    override fun confirm(title: String, done: (Boolean) -> Unit) {
        confirming = done
    }

    /** The finger is recognised: the key signs what it was given. */
    fun touch() {
        signing!!("signed ${bytes!!.decodeToString()}".toByteArray())
    }

    fun cancel() = signing!!(null)

    var abandoned = 0
    override fun abandon() {
        abandoned++
        cancel()
    }
    fun answer(yes: Boolean) = confirming!!(yes)
    val asksToConfirm get() = confirming != null
}

class FakeStore(override var pairing: Pairing?) : Store

class FakePush : Push {
    var registered = 0
    var forgotten = 0
    var failForget = false
    override fun status() = "Notifications: on."
    override fun register() {
        registered++
    }

    override fun forget() {
        forgotten++
        if (failForget) throw IllegalStateException("Firebase not initialized")
    }
}

/** A model with everything around it faked. */
class World(paired: Pairing? = PAIRED) {
    val time = FakeTime()
    val pc = FakePc()
    val keys = FakeKeys()
    val store = FakeStore(paired)
    val push = FakePush()
    val finger = FakeFinger()
    val io = Queue()
    val heard = mutableListOf<Snapshot?>()
    val model = Model(pc, keys, store, time, push, "Pixel", io, { it() }).also { m -> m.heard = { heard.add(it) } }

    val screen get() = model.screen
    val home get() = screen as Screen.Home
    val approval get() = screen as Screen.Approval

    /** Time passes, with the app's own ticks. */
    fun pass(ms: Long) {
        time.ms += ms
        model.tick()
    }

    /** Opens the app with these waiting, opens the first and lets the tap guard pass. */
    fun reading(vararg requests: Request): World {
        pc.next = snapshot(*requests)
        model.resumed()
        model.openRequest(requests[0].id)
        pass(600)
        return this
    }
}
