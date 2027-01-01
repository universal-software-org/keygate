package org.universalsoftware.keygate.model

/** The PC, as far as the app asks it anything. `net.Link` is the real one; calls block and throw [PcException]. */
interface Pc {
    fun invite(qr: String): Invite
    /** Sends the public keys (and optional RSA-2048 warm unlock key); returns the code to compare. */
    fun pair(
        invite: Invite, approval: ByteArray, connection: ByteArray, name: String, unlock: ByteArray? = null,
    ): String
    /** `null`: the user has not answered at the PC. An empty array: refused. Else the pairing id. */
    fun pairStatus(invite: Invite): ByteArray?
    fun fetch(pairing: Pairing): Snapshot
    fun approve(pairing: Pairing, handle: Long, choice: Int, signature: ByteArray): Outcome
    fun deny(pairing: Pairing, id: ByteArray): Outcome
    fun sendToken(pairing: Pairing, token: String)
    fun sealWarmUnlock(
        pairing: Pairing, offerPlain: ByteArray, nonce: ByteArray, hostP384Pub: ByteArray, hostMlkemEk: ByteArray, hours: Int,
    ): ByteArray = offerPlain
    fun sendWarmUnlock(pairing: Pairing, sealedFrame: ByteArray) {}
    fun lockVault(pairing: Pairing) {}
    /** The bytes for the fingerprint. Throws IllegalArgumentException with the reason. */
    fun signedBytes(handle: Long, choice: Int): ByteArray
    fun describe(list: String): List<String>
}

class PublicKeys(
    val approval: ByteArray,
    val connection: ByteArray,
    val note: String?,
    val unlock: ByteArray? = null,
)

/** Why keys could not be made, in words. */
class KeysRefused(message: String) : Exception(message)

interface Keys {
    /** Deletes what there is and makes keys anew (`withUnlock`: also creates RSA-2048 warm unlock key). */
    fun create(withUnlock: Boolean = false): PublicKeys
    /** False: the approval key is gone or a new fingerprint made it useless. */
    fun usable(): Boolean
    fun delete()
}

/** The fingerprint. The callbacks come on the main thread. */
interface Finger {
    /** Signs with the approval key. `null`: cancelled or not recognised. */
    fun sign(bytes: ByteArray, title: String, detail: String, done: (ByteArray?) -> Unit)
    /** Decrypts a warm unlock offer with the hardware RSA-2048 OAEP key. `null`: cancelled or failed. */
    fun decrypt(ciphertext: ByteArray, title: String, detail: String, done: (ByteArray?) -> Unit) = done(null)
    /** Takes the prompt of [sign] away: there is nothing left to sign. Its callback gets `null`. */
    fun abandon()
    /** Only asks whether it is the user. */
    fun confirm(title: String, done: (Boolean) -> Unit)
}

interface Store {
    var pairing: Pairing?
}

interface Clock {
    /** Monotonic milliseconds, counting sleep. */
    fun now(): Long
    /** The time of day when [now] will be `at`, as the phone writes it. */
    fun timeOfDay(at: Long): String
}

interface Push {
    /** "Notifications: …" for the home screen. */
    fun status(): String
    /** Gets a token and gives it to the PC, in the background, unless this run of the app did. */
    fun register()
    fun forget()
}

fun interface Runner {
    fun run(block: () -> Unit)
}
