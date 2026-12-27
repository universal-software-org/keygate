package org.universalsoftware.keygate

/**
 * The Rust library (crates/keygate-app). It parses the protocol, checks requests and builds every byte that gets signed.
 * A refusal is an IllegalArgumentException with words for the user; a bug in Rust is another RuntimeException.
 */
object Core {
    init {
        System.loadLibrary("keygate_app")
    }

    external fun qr(text: String): String
    external fun pairingCode(qr: String, approval: ByteArray, connection: ByteArray, name: String): String
    external fun pairMessage(qr: String, approval: ByteArray, connection: ByteArray, name: String): ByteArray
    external fun connectBytes(challenge: ByteArray, pairingId: ByteArray, fingerprint: ByteArray): ByteArray
    external fun pairStatusBytes(challenge: ByteArray, fingerprint: ByteArray): ByteArray
    external fun auth(signature: ByteArray): ByteArray
    external fun pairStatus(signature: ByteArray): ByteArray
    external fun list(): ByteArray
    external fun deny(id: ByteArray): ByteArray
    external fun pushToken(token: String): ByteArray
    external fun reply(payload: ByteArray): String
    external fun state(
        payload: ByteArray, known: String, pairingId: ByteArray, approval: ByteArray, wall: Long, nowMs: Long,
    ): String
    external fun signedBytes(handle: Long, choice: Int, nowMs: Long): ByteArray
    external fun approve(handle: Long, choice: Int, signature: ByteArray): ByteArray
    external fun describe(known: String): String
}
