package org.universalsoftware.keygate.device

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import org.universalsoftware.keygate.BuildConfig
import org.universalsoftware.keygate.model.Keys
import org.universalsoftware.keygate.model.KeysRefused
import org.universalsoftware.keygate.model.PublicKeys
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * The phone's keys in Android Keystore, none exportable.
 * - Approval key: P-256 in StrongBox (or TEE fallback), per-use strong biometric (hardware-constrained to P-256 on StrongBox).
 * - Connection key: P-384 in TEE, no biometric required so background pushes can be followed while locked.
 * - Optional unlock key: RSA-2048 OAEP-SHA256 (MGF1-SHA256) in StrongBox (or TEE fallback), per-use strong biometric.
 */
class DeviceKeys(private val context: Context) : Keys {
    private val store: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun create(withUnlock: Boolean): PublicKeys {
        delete()
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val approval = try {
            approvalKey(strongBox)
        } catch (e: ProviderException) {
            // StrongBoxUnavailableException is one of these.
            if (!strongBox) throw KeysRefused(NO_KEY)
            approvalKey(false)
        } catch (e: GeneralSecurityException) {
            throw KeysRefused(NO_KEY)
        } catch (e: IllegalStateException) {
            throw KeysRefused(NO_KEY)
        }
        val note = judge(approval.private)
        val unlock = if (withUnlock) {
            val pair = try {
                unlockKey(strongBox)
            } catch (e: ProviderException) {
                if (!strongBox) throw KeysRefused(NO_KEY)
                unlockKey(false)
            } catch (e: GeneralSecurityException) {
                throw KeysRefused(NO_KEY)
            } catch (e: IllegalStateException) {
                throw KeysRefused(NO_KEY)
            }
            judge(pair.private)
            pair.public.encoded
        } else {
            null
        }
        val connection = generate(connectionSpec().build())
        return PublicKeys(point(approval, SPKI_P256, POINT_P256), point(connection, SPKI_P384, POINT_P384), note, unlock)
    }

    private fun unlockKey(strongBox: Boolean): KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, PROVIDER)
        generator.initialize(
            KeyGenParameterSpec.Builder(UNLOCK, KeyProperties.PURPOSE_DECRYPT)
                .setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setMgf1Digests(KeyProperties.DIGEST_SHA256)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setUnlockedDeviceRequired(true)
                .setIsStrongBoxBacked(strongBox)
                .build(),
        )
        return generator.generateKeyPair()
    }

    private fun approvalSpec() = KeyGenParameterSpec.Builder(APPROVAL, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)

    private fun connectionSpec() = KeyGenParameterSpec.Builder(CONNECTION, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp384r1"))
        .setDigests(KeyProperties.DIGEST_SHA384)

    private fun approvalKey(strongBox: Boolean): KeyPair = generate(
        approvalSpec()
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build(),
    )

    private fun generate(spec: KeyGenParameterSpec): KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        generator.initialize(spec)
        return generator.generateKeyPair()
    }

    /** Refuses a key that is not in secure hardware; a debug build takes it and says so. */
    private fun judge(key: PrivateKey): String? {
        val info = info(key)
        return try {
            Level.judge(info.securityLevel, info.isUserAuthenticationRequirementEnforcedBySecureHardware, BuildConfig.DEBUG)
        } catch (e: KeysRefused) {
            delete()
            throw e
        }
    }

    private fun info(key: PrivateKey): KeyInfo =
        KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)

    /**
     * What Android itself says about the two keys, for the debug build's check on a device (`KeyCheck`): the JVM tests
     * have no Keystore.
     */
    fun properties(): Map<String, Any> {
        val approval = store.getKey(APPROVAL, null) as PrivateKey
        val connection = store.getKey(CONNECTION, null) as PrivateKey
        val asked = info(approval)
        val free = info(connection)
        return mapOf(
            "approval.userAuthentication" to asked.isUserAuthenticationRequired,
            "approval.strongBiometricOnly" to (asked.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG),
            "approval.everySignature" to (asked.userAuthenticationValidityDurationSeconds == 0),
            "approval.endsWithNewFinger" to asked.isInvalidatedByBiometricEnrollment,
            "approval.notExportable" to (approval.encoded == null),
            "connection.noAuthentication" to !free.isUserAuthenticationRequired,
            "connection.notExportable" to (connection.encoded == null),
        )
    }

    /** The uncompressed point, which ends the X.509 SPKI form of an EC key. */
    private fun point(pair: KeyPair, spkiSize: Int, pointSize: Int): ByteArray {
        val encoded = pair.public.encoded
        check(encoded.size == spkiSize && encoded[encoded.size - pointSize] == 4.toByte())
        return encoded.copyOfRange(encoded.size - pointSize, encoded.size)
    }

    /** A signature object for the approval key, to be unlocked by the fingerprint. */
    fun approvalSignature(): Signature {
        val key = store.getKey(APPROVAL, null) as PrivateKey? ?: throw KeyPermanentlyInvalidatedException()
        return Signature.getInstance(APPROVAL_ALGORITHM).apply { initSign(key) }
    }

    /** An RSA-2048 OAEP-SHA256 (MGF1-SHA256) decrypt cipher for warm vault unlock, to be unlocked by the fingerprint. */
    fun unlockCipher(): Cipher {
        val key = store.getKey(UNLOCK, null) as PrivateKey? ?: throw KeyPermanentlyInvalidatedException()
        val spec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
        return Cipher.getInstance(UNLOCK_ALGORITHM).apply { init(Cipher.DECRYPT_MODE, key, spec) }
    }

    override fun usable(): Boolean = try {
        approvalSignature()
        true
    } catch (e: KeyPermanentlyInvalidatedException) {
        false
    } catch (e: GeneralSecurityException) {
        // A locked phone cannot say; the key is judged when it is used.
        store.containsAlias(APPROVAL)
    }

    fun connectionSign(bytes: ByteArray): ByteArray {
        val key = store.getKey(CONNECTION, null) as PrivateKey? ?: throw GeneralSecurityException("no key")
        return Signature.getInstance(CONNECTION_ALGORITHM).run {
            initSign(key)
            update(bytes)
            sign()
        }
    }

    override fun delete() {
        for (alias in listOf(APPROVAL, CONNECTION, UNLOCK)) if (store.containsAlias(alias)) store.deleteEntry(alias)
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val APPROVAL = "approval"
        const val CONNECTION = "connection"
        const val UNLOCK = "unlock"
        const val APPROVAL_ALGORITHM = "SHA256withECDSA"
        const val CONNECTION_ALGORITHM = "SHA384withECDSA"
        const val UNLOCK_ALGORITHM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        const val SPKI_P256 = 91
        const val POINT_P256 = 65
        const val SPKI_P384 = 120
        const val POINT_P384 = 97
        const val NO_KEY = "The approval key could not be made. Add a fingerprint and a screen lock in Android settings."
    }
}
