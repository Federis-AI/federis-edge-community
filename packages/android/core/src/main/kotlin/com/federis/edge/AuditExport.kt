package com.federis.edge

import kotlinx.coroutines.CancellationException
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.security.AlgorithmParameters
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.util.Collections

/** Host-owned signing key; no private key is stored in the core. Sign only the supplied snapshot payload. */
fun interface AuditExportSigner { suspend fun sign(payload: ByteArray): ByteArray }

/** Only authenticated, bounded metadata from one snapshot. No claim of completeness or trusted time. */
class VerifiedAuditSnapshot internal constructor(val scopeId: String, val exportedAtMillis: Long, events: List<AuditEvent>) {
    val events: List<AuditEvent> = Collections.unmodifiableList(events.toList())
}

/** JVM verifier: no Android, storage, network or private-key dependency. Enroll the expected key separately. */
object AuditExportVerifier {
    fun verify(encoded: ByteArray, expectedScopeId: String, expectedChallenge: ByteArray, pinnedKey: PublicKey): VerifiedAuditSnapshot = try {
        AuditSnapshotCodec.verify(encoded, expectedScopeId, expectedChallenge, pinnedKey)
    } catch (e: EdgeException) { throw e }
    catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
}

internal object AuditSnapshotCodec {
    private const val ENVELOPE = 0x46454145 // FEAE
    private const val PAYLOAD = 0x46454153 // FEAS
    private const val VERSION = 1
    private const val CHALLENGE_BYTES = 32
    private const val MAX_PAYLOAD = 2_097_000
    const val MAX_EVENTS = 10_000

    fun checkBinding(scopeId: String, challenge: ByteArray, key: PublicKey) {
        if (!validId(scopeId) || challenge.size != CHALLENGE_BYTES || !isP256(key)) deny(Reason.AUDIT_UNAVAILABLE)
    }

    private fun isP256(key: PublicKey): Boolean {
        if (key !is ECPublicKey) return false
        val expected = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        return key.params.curve == expected.curve && key.params.generator == expected.generator &&
            key.params.order == expected.order && key.params.cofactor == expected.cofactor
    }

    suspend fun sign(scopeId: String, challenge: ByteArray, time: Long, events: List<AuditEvent>, key: PublicKey,
                     signer: AuditExportSigner): ByteArray = try {
        checkBinding(scopeId, challenge, key)
        val payload = payload(scopeId, challenge, time, events)
        val returned = signer.sign(payload.copyOf())
        if (returned.size !in 8..80) deny(Reason.AUDIT_UNAVAILABLE)
        val signature = returned.copyOf()
        val wire = encodeBinary { out ->
            out.writeInt(ENVELOPE); out.writeInt(payload.size); out.write(payload); out.writeInt(signature.size); out.write(signature)
        }
        // Never deliver a malformed snapshot or a signature made by a different key.
        verify(wire, scopeId, challenge, key)
        wire
    } catch (e: CancellationException) { throw e }
    catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }

    fun verify(encoded: ByteArray, expectedScopeId: String, expectedChallenge: ByteArray, key: PublicKey): VerifiedAuditSnapshot {
        checkBinding(expectedScopeId, expectedChallenge, key)
        if (encoded.size !in 1..(MAX_PAYLOAD + 92)) deny(Reason.AUDIT_UNAVAILABLE)
        val wire = encoded.copyOf()
        val challenge = expectedChallenge.copyOf()
        val (payload, signature) = DataInputStream(ByteArrayInputStream(wire)).use { input ->
            if (input.readInt() != ENVELOPE) deny(Reason.AUDIT_UNAVAILABLE)
            val size = input.readInt()
            if (size !in 1..MAX_PAYLOAD || size > input.available() - 4) deny(Reason.AUDIT_UNAVAILABLE)
            val data = ByteArray(size); input.readFully(data)
            val signatureSize = input.readInt()
            if (signatureSize !in 8..80 || signatureSize != input.available()) deny(Reason.AUDIT_UNAVAILABLE)
            val sig = ByteArray(signatureSize); input.readFully(sig)
            data to sig
        }
        val verifier = Signature.getInstance("SHA256withECDSA").apply { initVerify(key); update(payload) }
        if (!verifier.verify(signature)) deny(Reason.AUDIT_UNAVAILABLE)
        return DataInputStream(ByteArrayInputStream(payload)).use { input ->
            if (input.readInt() != PAYLOAD || input.readInt() != VERSION) deny(Reason.AUDIT_UNAVAILABLE)
            val scope = input.readUTF()
            val boundChallenge = ByteArray(CHALLENGE_BYTES); input.readFully(boundChallenge)
            if (scope != expectedScopeId || !MessageDigest.isEqual(challenge, boundChallenge)) deny(Reason.AUDIT_UNAVAILABLE)
            val time = input.readLong(); val count = input.readInt()
            if (time < 0 || count !in 0..MAX_EVENTS) deny(Reason.AUDIT_UNAVAILABLE)
            val events = List(count) { readAuditEvent(input) }
            if (input.available() != 0 || !payload(scope, boundChallenge, time, events).contentEquals(payload)) deny(Reason.AUDIT_UNAVAILABLE)
            VerifiedAuditSnapshot(scope, time, events)
        }
    }

    private fun payload(scopeId: String, challenge: ByteArray, time: Long, events: List<AuditEvent>): ByteArray {
        if (events.size !in 0..MAX_EVENTS || time < 0) deny(Reason.AUDIT_UNAVAILABLE)
        return encodeBinary { out ->
            out.writeInt(PAYLOAD); out.writeInt(VERSION); out.writeUTF(scopeId); out.write(challenge)
            out.writeLong(time); out.writeInt(events.size)
            events.forEach { writeAuditEvent(out, it) }
        }.also { if (it.size > MAX_PAYLOAD) deny(Reason.AUDIT_UNAVAILABLE) }
    }
}
