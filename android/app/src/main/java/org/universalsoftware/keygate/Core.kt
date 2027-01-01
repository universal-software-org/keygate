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
    external fun pairingCodeWithUnlock(
        qr: String, approval: ByteArray, connection: ByteArray, name: String, unlock: ByteArray?,
    ): String
    external fun pairMessage(qr: String, approval: ByteArray, connection: ByteArray, name: String): ByteArray
    external fun pairMessageWithUnlock(
        qr: String, approval: ByteArray, connection: ByteArray, name: String, unlock: ByteArray?,
    ): ByteArray
    external fun connectBytes(challenge: ByteArray, pairingId: ByteArray, fingerprint: ByteArray): ByteArray
    external fun pairStatusBytes(challenge: ByteArray, fingerprint: ByteArray): ByteArray
    external fun auth(signature: ByteArray): ByteArray
    external fun pairStatus(signature: ByteArray): ByteArray
    external fun list(): ByteArray
    external fun deny(id: ByteArray): ByteArray
    external fun pushToken(token: String): ByteArray
    external fun lockVault(): ByteArray
    external fun warmUnlock(
        offerPlain: ByteArray, pairingId: ByteArray, nonce: ByteArray, hostP384Pub: ByteArray, hostMlkemEk: ByteArray, hours: Int,
    ): ByteArray
    external fun reply(payload: ByteArray): String
    external fun state(
        payload: ByteArray, known: String, pairingId: ByteArray, approval: ByteArray, wall: Long, nowMs: Long,
    ): String
    external fun signedBytes(handle: Long, choice: Int, nowMs: Long): ByteArray
    external fun approve(handle: Long, choice: Int, signature: ByteArray): ByteArray
    external fun describe(known: String): String
    external fun modelNew(initJson: String, nowMs: Long): Long
    external fun modelScreen(handle: Long): String
    external fun modelDispatch(handle: Long, eventJson: String, nowMs: Long): String
    external fun modelDrop(handle: Long): Int
    external fun noticeOf(snapshotJson: String): String
    external fun noticeText(noticeJson: String, locked: Boolean): String
    external fun noticeShownAfter(noticeJson: String, quiet: Boolean, up: Boolean): Boolean
    external fun noticeOutdates(noticeJson: String, title: String?): Boolean
    external fun oneLine(text: String, breaks: String): String
    external fun moreText(count: Int): String
    external fun durationText(seconds: Int): String
    external fun mergeEndpoints(freshJson: String, oldJson: String): String
}
