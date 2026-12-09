package com.federis.edge.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.federis.edge.AuditExportSigner
import com.federis.edge.EdgeException
import com.federis.edge.Reason
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Explicit Android Keystore key provisioning and existing-key signing. No upload or attestation claim. */
object AndroidAuditSigningKeys {
    private fun alias(namespace: String): String {
        if (!namespace.matches(Regex("[A-Za-z0-9_.-]{1,40}"))) throw EdgeException(Reason.CONFIG_INVALID)
        return "federis-edge-audit-signing.$namespace"
    }

    private fun lock(context: Context, namespace: String) = AndroidAtomicBlobStore(
        File(context.applicationContext.noBackupFilesDir, "federis-edge"), "$namespace.audit-export-key", 1024)

    /** Call only during an explicit enrollment/rotation workflow. Existing key is never replaced here. */
    suspend fun provision(context: Context, namespace: String): PublicKey = withContext(Dispatchers.IO) {
        val alias = alias(namespace)
        try {
            lock(context, namespace).transaction { before ->
                val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                val public = if (store.containsAlias(alias)) {
                    check(store.getKey(alias, null) is PrivateKey)
                    checkNotNull(store.getCertificate(alias)).publicKey
                } else {
                    KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
                        initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256).build())
                    }.generateKeyPair().public
                }
                before to public
            }
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { throw EdgeException(Reason.AUDIT_UNAVAILABLE) }
    }

    /** The expected public key must come from the host's independent enrollment record, not the export. */
    fun signer(context: Context, namespace: String, enrolledKey: PublicKey): AuditExportSigner {
        val alias = alias(namespace)
        val app = context.applicationContext
        val expected = enrolledKey.encoded?.copyOf() ?: throw EdgeException(Reason.AUDIT_UNAVAILABLE)
        return AuditExportSigner { payload ->
            withContext(Dispatchers.IO) {
                try {
                    // No implicit key generation or fallback when a key disappears or changes.
                    lock(app, namespace).transaction { before ->
                        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                        val key = store.getKey(alias, null) as? PrivateKey ?: throw EdgeException(Reason.AUDIT_UNAVAILABLE)
                        val public = checkNotNull(store.getCertificate(alias)).publicKey
                        check(public.encoded.contentEquals(expected))
                        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(key); update(payload) }.sign()
                        before to signature
                    }
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { throw EdgeException(Reason.AUDIT_UNAVAILABLE) }
            }
        }
    }
}
