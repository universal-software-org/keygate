package org.universalsoftware.keygate.device

import android.content.Context
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import org.universalsoftware.keygate.model.Finger
import java.security.GeneralSecurityException

/** Android's fingerprint prompt. For a signature the approval key is its CryptoObject: no finger, no signature. */
class BiometricFinger(private val context: Context, private val keys: DeviceKeys) : Finger {
    private var prompted: CancellationSignal? = null

    override fun abandon() {
        prompted?.cancel()
    }

    override fun sign(bytes: ByteArray, title: String, detail: String, done: (ByteArray?) -> Unit) {
        val signature = try {
            keys.approvalSignature()
        } catch (e: GeneralSecurityException) {
            return done(null)
        }
        ask(title, detail, BiometricPrompt.CryptoObject(signature)) { result ->
            val unlocked = result?.cryptoObject?.signature
            val signed = try {
                unlocked?.run {
                    update(bytes)
                    sign()
                }
            } catch (e: GeneralSecurityException) {
                null
            }
            done(signed)
        }
    }

    override fun decrypt(ciphertext: ByteArray, title: String, detail: String, done: (ByteArray?) -> Unit) {
        val cipher = try {
            keys.unlockCipher()
        } catch (e: GeneralSecurityException) {
            return done(null)
        }
        ask(title, detail, BiometricPrompt.CryptoObject(cipher)) { result ->
            val unlocked = result?.cryptoObject?.cipher
            val plain = try {
                unlocked?.doFinal(ciphertext)
            } catch (e: GeneralSecurityException) {
                null
            }
            done(plain)
        }
    }

    override fun confirm(title: String, done: (Boolean) -> Unit) = ask(title, "Keygate", null) { done(it != null) }

    private fun ask(
        title: String,
        detail: String,
        crypto: BiometricPrompt.CryptoObject?,
        done: (BiometricPrompt.AuthenticationResult?) -> Unit,
    ) {
        val executor = context.mainExecutor
        val prompt = BiometricPrompt.Builder(context)
            .setTitle(title)
            .setSubtitle(detail)
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .setConfirmationRequired(true)
            .setNegativeButton("Cancel", executor) { _, _ -> done(null) }
            .build()
        // A finger that is not recognised leaves the prompt up; only an error or a match ends it.
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationError(code: Int, message: CharSequence?) = done(null)
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = done(result)
        }
        val cancel = CancellationSignal()
        prompted = cancel
        if (crypto == null) prompt.authenticate(cancel, executor, callback)
        else prompt.authenticate(crypto, cancel, executor, callback)
    }
}
