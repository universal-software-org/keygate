package org.universalsoftware.keygate.net

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.universalsoftware.keygate.Core
import org.universalsoftware.keygate.model.Clock
import org.universalsoftware.keygate.model.Endpoint
import org.universalsoftware.keygate.model.Invite
import org.universalsoftware.keygate.model.Outcome
import org.universalsoftware.keygate.model.Pairing
import org.universalsoftware.keygate.model.Pc
import org.universalsoftware.keygate.model.PcException
import org.universalsoftware.keygate.model.Snapshot
import org.universalsoftware.keygate.model.Trouble
import org.universalsoftware.keygate.model.stringOrNull
import org.universalsoftware.keygate.model.strings
import java.io.IOException
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/** How long a connection may take to be made, and in all. */
data class Timeouts(val connectMs: Int = 5000, val totalMs: Int = 20000, val staggerMs: Long = 250)

/**
 * The conversation with the bridge. Rust builds and reads every message; this only moves frames and has the connection key
 * sign the challenge.
 *
 * `wall`: Unix seconds. `connectionSign`: ECDSA with SHA-256 by the connection key, DER.
 */
class Link(
    private val clock: Clock,
    private val wall: () -> Long,
    private val connectionSign: (ByteArray) -> ByteArray,
    private val timeouts: Timeouts = Timeouts(),
) : Pc {
    private class Talk(val bridge: Bridge, val challenge: ByteArray) {
        fun ask(frame: ByteArray): ByteArray {
            bridge.write(frame)
            return bridge.read()
        }
    }

    private fun openOne(endpoint: Endpoint, fingerprint: ByteArray): Talk {
        try {
            val bridge = Bridge.open(endpoint.host, endpoint.port, fingerprint, timeouts.connectMs, timeouts.totalMs)
            try {
                val hello = reply(bridge.read())
                if (hello.getString("type") != "hello") throw PcException(Trouble.UNREADABLE)
                return Talk(bridge, decode(hello.getString("challenge")))
            } catch (e: Exception) {
                bridge.close()
                throw e
            }
        } catch (e: PcException) {
            throw e
        } catch (e: IOException) {
            val wrong = generateSequence<Throwable>(e) { it.cause }.any { it is WrongCertificate }
            throw PcException(if (wrong) Trouble.WRONG_CERTIFICATE else Trouble.UNREACHABLE, e)
        } catch (e: IllegalArgumentException) {
            throw PcException(Trouble.UNREADABLE, e)
        } catch (e: JSONException) {
            throw PcException(Trouble.UNREADABLE, e)
        }
    }

    /**
     * Connects to the first reachable endpoint whose certificate matches `fingerprint`.
     * Multiple endpoints are raced with RFC 8305 staggering (connections only; `talk` runs once on the single winner).
     * A wrong-certificate host fails over to remaining endpoints; if all fail, `WRONG_CERTIFICATE` is raised only when
     * no other endpoint failed as unreachable (avoiding false MITM alarms on reused private IPs).
     */
    private fun <T> connectAny(endpoints: List<Endpoint>, fingerprint: ByteArray, talk: (Talk) -> T): T {
        val list = endpoints.ifEmpty { throw PcException(Trouble.UNREACHABLE) }
        val winner = if (list.size == 1) {
            openOne(list[0], fingerprint)
        } else {
            race(list, fingerprint)
        }
        return winner.bridge.use {
            try {
                talk(winner)
            } catch (e: PcException) {
                throw e
            } catch (e: IOException) {
                throw PcException(Trouble.UNREACHABLE, e)
            } catch (e: IllegalArgumentException) {
                throw PcException(Trouble.UNREADABLE, e)
            }
        }
    }

    private fun race(endpoints: List<Endpoint>, fingerprint: ByteArray): Talk {
        val won = AtomicBoolean(false)
        val winner = AtomicReference<Talk?>(null)
        val firstError = AtomicReference<PcException?>(null)
        val wrongCert = AtomicReference<PcException?>(null)
        val done = CountDownLatch(1)
        val remaining = CountDownLatch(endpoints.size)

        endpoints.forEachIndexed { index, endpoint ->
            thread(isDaemon = true, name = "connect-$index") {
                try {
                    if (index > 0 && done.await(index * timeouts.staggerMs, TimeUnit.MILLISECONDS)) {
                        return@thread
                    }
                    if (won.get()) return@thread
                    val talk = openOne(endpoint, fingerprint)
                    if (won.compareAndSet(false, true)) {
                        winner.set(talk)
                        done.countDown()
                    } else {
                        talk.bridge.close()
                    }
                } catch (e: PcException) {
                    if (e.trouble == Trouble.WRONG_CERTIFICATE) wrongCert.compareAndSet(null, e)
                    else firstError.compareAndSet(null, e)
                } catch (e: Exception) {
                    firstError.compareAndSet(null, PcException(Trouble.UNREADABLE, e))
                } finally {
                    remaining.countDown()
                    if (remaining.count == 0L) done.countDown()
                }
            }
        }

        done.await(timeouts.totalMs.toLong(), TimeUnit.MILLISECONDS)
        winner.get()?.let { return it }
        // Avoid false MITM alarms when a reused private IP hits an unrelated host while other endpoints were unreachable.
        throw firstError.get() ?: wrongCert.get() ?: PcException(Trouble.UNREACHABLE)
    }

    private fun reply(payload: ByteArray): JSONObject {
        val json = JSONObject(Core.reply(payload))
        if (json.getString("type") == "denied") throw PcException(Trouble.REMOVED)
        return json
    }

    private fun expect(payload: ByteArray, type: String): JSONObject {
        val json = reply(payload)
        if (json.getString("type") != type) throw PcException(Trouble.UNREADABLE)
        return json
    }

    private fun <T> authenticated(pairing: Pairing, talk: (Talk) -> T): T =
        connectAny(pairing.endpoints, pairing.fingerprint) { it ->
            val signed = Core.connectBytes(it.challenge, pairing.id, pairing.fingerprint)
            expect(it.ask(Core.auth(connectionSign(signed))), "ok")
            talk(it)
        }

    override fun invite(qr: String): Invite {
        val json = JSONObject(Core.qr(qr))
        val address = json.getString("address")
        val port = json.getInt("port")
        val eps = parseEndpoints(json.optJSONArray("endpoints")).ifEmpty { listOf(Endpoint(address, port)) }
        return Invite(qr, address, port, decode(json.getString("fingerprint")), eps)
    }

    private fun parseEndpoints(arr: JSONArray?): List<Endpoint> {
        if (arr == null) return emptyList()
        return (0 until arr.length()).mapNotNull { i ->
            val obj = arr.optJSONObject(i) ?: return@mapNotNull null
            val host = obj.optString("host", "")
            val port = obj.optInt("port", 0)
            if (host.isNotEmpty() && port in 1..65535) Endpoint(host, port) else null
        }
    }

    override fun pair(
        invite: Invite, approval: ByteArray, connection: ByteArray, name: String, unlock: ByteArray?,
    ): String {
        val message = if (unlock != null) Core.pairMessageWithUnlock(invite.qr, approval, connection, name, unlock)
        else Core.pairMessage(invite.qr, approval, connection, name)
        val code = if (unlock != null) Core.pairingCodeWithUnlock(invite.qr, approval, connection, name, unlock)
        else Core.pairingCode(invite.qr, approval, connection, name)
        connectAny(invite.endpoints, invite.fingerprint) { expect(it.ask(message), "pairing") }
        return code
    }

    override fun pairStatus(invite: Invite): ByteArray? =
        connectAny(invite.endpoints, invite.fingerprint) {
            val signed = Core.pairStatusBytes(it.challenge, invite.fingerprint)
            val answer = expect(it.ask(Core.pairStatus(connectionSign(signed))), "pairing")
            when (answer.getString("state")) {
                "confirmed" -> decode(answer.stringOrNull("pairing").orEmpty())
                "refused" -> ByteArray(0)
                else -> null
            }
        }

    override fun fetch(pairing: Pairing): Snapshot = authenticated(pairing) {
        val payload = it.ask(Core.list())
        expect(payload, "state")
        val text = Core.state(payload, pairing.list, pairing.id, pairing.approval, wall(), clock.now())
        Snapshot.parse(text)
    }

    private fun outcome(pairing: Pairing, frame: ByteArray): Outcome = authenticated(pairing) {
        when (expect(it.ask(frame), "result").getString("outcome")) {
            "signed" -> Outcome.SIGNED
            "refused" -> Outcome.REFUSED
            "gone" -> Outcome.GONE
            "not_accepted" -> Outcome.NOT_ACCEPTED
            else -> Outcome.NO_ANSWER
        }
    }

    override fun approve(pairing: Pairing, handle: Long, choice: Int, signature: ByteArray): Outcome =
        outcome(pairing, Core.approve(handle, choice, signature))

    override fun deny(pairing: Pairing, id: ByteArray): Outcome = outcome(pairing, Core.deny(id))

    override fun sendToken(pairing: Pairing, token: String) {
        val message = Core.pushToken(token)
        authenticated(pairing) { expect(it.ask(message), "ok") }
    }

    override fun sealWarmUnlock(
        pairing: Pairing, offerPlain: ByteArray, nonce: ByteArray, hostP384Pub: ByteArray, hostMlkemEk: ByteArray, hours: Int,
    ): ByteArray = Core.warmUnlock(offerPlain, pairing.id, nonce, hostP384Pub, hostMlkemEk, hours)

    override fun sendWarmUnlock(pairing: Pairing, sealedFrame: ByteArray) {
        authenticated(pairing) { expect(it.ask(sealedFrame), "ok") }
    }

    override fun lockVault(pairing: Pairing) {
        val message = Core.lockVault()
        authenticated(pairing) { expect(it.ask(message), "ok") }
    }

    override fun signedBytes(handle: Long, choice: Int): ByteArray = Core.signedBytes(handle, choice, clock.now())

    override fun describe(list: String): List<String> = JSONArray(Core.describe(list)).strings()

    private fun decode(text: String): ByteArray = Base64.getDecoder().decode(text)
}
