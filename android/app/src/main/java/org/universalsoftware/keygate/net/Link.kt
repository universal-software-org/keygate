package org.universalsoftware.keygate.net

import org.json.JSONObject
import org.universalsoftware.keygate.Core
import org.universalsoftware.keygate.model.Clock
import org.universalsoftware.keygate.model.Invite
import org.universalsoftware.keygate.model.Outcome
import org.universalsoftware.keygate.model.Pairing
import org.universalsoftware.keygate.model.Pc
import org.universalsoftware.keygate.model.PcException
import org.universalsoftware.keygate.model.Snapshot
import org.universalsoftware.keygate.model.Trouble
import org.universalsoftware.keygate.model.strings
import org.universalsoftware.keygate.model.stringOrNull
import java.io.IOException
import java.util.Base64
import org.json.JSONArray

/** How long a connection may take to be made, and in all. */
data class Timeouts(val connectMs: Int = 5000, val totalMs: Int = 20000)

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

    private fun <T> connect(address: String, port: Int, fingerprint: ByteArray, talk: (Talk) -> T): T {
        try {
            Bridge.open(address, port, fingerprint, timeouts.connectMs, timeouts.totalMs).use { bridge ->
                val hello = reply(bridge.read())
                if (hello.getString("type") != "hello") throw PcException(Trouble.UNREADABLE)
                return talk(Talk(bridge, decode(hello.getString("challenge"))))
            }
        } catch (e: IOException) {
            val wrong = generateSequence<Throwable>(e) { it.cause }.any { it is WrongCertificate }
            throw PcException(if (wrong) Trouble.WRONG_CERTIFICATE else Trouble.UNREACHABLE, e)
        } catch (e: IllegalArgumentException) {
            throw PcException(Trouble.UNREADABLE, e)
        }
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
        connect(pairing.address, pairing.port, pairing.fingerprint) { it ->
            val signed = Core.connectBytes(it.challenge, pairing.id, pairing.fingerprint)
            expect(it.ask(Core.auth(connectionSign(signed))), "ok")
            talk(it)
        }

    override fun invite(qr: String): Invite {
        val json = JSONObject(Core.qr(qr))
        return Invite(qr, json.getString("address"), json.getInt("port"), decode(json.getString("fingerprint")))
    }

    override fun pair(invite: Invite, approval: ByteArray, connection: ByteArray, name: String): String {
        val message = Core.pairMessage(invite.qr, approval, connection, name)
        val code = Core.pairingCode(invite.qr, approval, connection, name)
        connect(invite.address, invite.port, invite.fingerprint) { expect(it.ask(message), "pairing") }
        return code
    }

    override fun pairStatus(invite: Invite): ByteArray? =
        connect(invite.address, invite.port, invite.fingerprint) {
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

    override fun signedBytes(handle: Long, choice: Int): ByteArray = Core.signedBytes(handle, choice, clock.now())

    override fun describe(list: String): List<String> = JSONArray(Core.describe(list)).strings()

    private fun decode(text: String): ByteArray = Base64.getDecoder().decode(text)
}
