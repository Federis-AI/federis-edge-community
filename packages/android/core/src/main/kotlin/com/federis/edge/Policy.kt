package com.federis.edge

import java.io.*
import java.net.URI
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey

class SignedPolicyBundle(val keyId: String, payload: ByteArray, signature: ByteArray) {
    init { if (!validId(keyId) || payload.size !in 1..PolicyCodec.MAX_BYTES || signature.size !in 8..80) deny(Reason.POLICY_INVALID) }
    private val content = payload.copyOf()
    private val signed = signature.copyOf()
    val payload: ByteArray get() = content.copyOf()
    val signature: ByteArray get() = signed.copyOf()
}
/** Bounded provisioning envelope; signature covers the payload, with key selection pinned by the host. */
object SignedPolicyBundleCodec {
    fun encode(bundle: SignedPolicyBundle): ByteArray = encodeBinary { out ->
        val payload = bundle.payload; val signature = bundle.signature
        out.writeInt(0x46454253); out.writeUTF(bundle.keyId)
        out.writeInt(payload.size); out.write(payload); out.writeInt(signature.size); out.write(signature)
    }
    fun decode(bytes: ByteArray): SignedPolicyBundle {
        if (bytes.size !in 1..(PolicyCodec.MAX_BYTES + 160)) deny(Reason.POLICY_INVALID)
        try {
            return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                if (input.readInt() != 0x46454253) deny(Reason.POLICY_INVALID)
                val keyId = input.readUTF(); val size = input.readInt()
                if (size !in 1..PolicyCodec.MAX_BYTES || size > input.available()) deny(Reason.POLICY_INVALID)
                val payload = ByteArray(size); input.readFully(payload)
                val signatureSize = input.readInt()
                if (signatureSize !in 8..80 || signatureSize != input.available()) deny(Reason.POLICY_INVALID)
                val signature = ByteArray(signatureSize); input.readFully(signature)
                SignedPolicyBundle(keyId, payload, signature)
            }
        } catch (e: EdgeException) { throw e } catch (_: Exception) { deny(Reason.POLICY_INVALID) }
    }
}

/** Canonical bounded version-1 payload. Sign the exact encoded bytes with SHA256withECDSA. */
object PolicyCodec {
    const val MAX_BYTES = 65_536
    fun encode(policy: Policy): ByteArray {
        validatePolicy(policy)
        return encodeBinary { out ->
            out.writeInt(0x46455031); out.writeLong(policy.revision); out.writeLong(policy.issuedAtMillis); out.writeLong(policy.expiresAtMillis)
            out.writeInt(policy.routes.size)
            policy.routes.sortedBy { it.id }.forEach { route ->
                out.writeUTF(route.id); out.writeUTF(route.providerId); out.writeUTF(route.modelId); out.writeInt(route.kind.ordinal); out.writeUTF(route.endpoint ?: "")
            }
            fun strings(values: Collection<String>, ordered: Boolean = false) {
                out.writeInt(values.size); (if (ordered) values else values.sorted()).forEach(out::writeUTF)
            }
            strings(policy.purposes); strings(policy.classifications); strings(policy.inputGuards, true); strings(policy.outputGuards, true)
            out.writeInt(policy.minimumAssurance.ordinal); out.writeBoolean(policy.allowNetwork)
            with(policy.limits) {
                out.writeInt(maxInputBytes); out.writeInt(maxOutputBytes); out.writeInt(maxOutputTokens); out.writeLong(timeoutMs)
                out.writeInt(maxConcurrentRequests); out.writeLong(minAvailableMemoryBytes); out.writeInt(minBatteryPercent)
            }
        }.also { if (it.size > MAX_BYTES) deny(Reason.POLICY_INVALID) }
    }
    fun decode(bytes: ByteArray): Policy {
        if (bytes.size !in 1..MAX_BYTES) deny(Reason.POLICY_INVALID)
        try {
            return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                if (input.readInt() != 0x46455031) deny(Reason.POLICY_INVALID)
                val revision = input.readLong(); val issued = input.readLong(); val expiry = input.readLong()
                fun count(max: Int): Int = input.readInt().also { if (it !in 1..max) deny(Reason.POLICY_INVALID) }
                val routes = List(count(32)) {
                    Route(input.readUTF(), input.readUTF(), input.readUTF(), ProviderKind.entries[input.readInt()], input.readUTF().ifEmpty { null })
                }
                fun strings(): List<String> = List(count(32)) { input.readUTF() }.also { if (it.distinct().size != it.size) deny(Reason.POLICY_INVALID) }
                val purposes = strings().toSet(); val classes = strings().toSet(); val guardsIn = strings(); val guardsOut = strings()
                val assurance = Assurance.entries[input.readInt()]; val network = input.readBoolean()
                val limits = Limits(input.readInt(), input.readInt(), input.readInt(), input.readLong(), input.readInt(), input.readLong(), input.readInt())
                val policy = Policy(revision, issued, expiry, routes, purposes, classes, guardsIn, guardsOut, assurance, network, limits)
                validatePolicy(policy)
                if (input.available() != 0 || !encode(policy).contentEquals(bytes)) deny(Reason.POLICY_INVALID)
                policy
            }
        } catch (_: Exception) { deny(Reason.POLICY_INVALID) }
    }
}
internal fun validatePolicy(policy: Policy) {
    try { policy.limits.validate() } catch (_: Exception) { deny(Reason.POLICY_INVALID) }
    if (policy.revision <= 0 || policy.issuedAtMillis < 0 || policy.expiresAtMillis <= policy.issuedAtMillis ||
        policy.expiresAtMillis - policy.issuedAtMillis > 86_400_000 || policy.routes.size !in 1..32 || policy.routes.map { it.id }.distinct().size != policy.routes.size) deny(Reason.POLICY_INVALID)
    for (values in listOf(policy.purposes, policy.classifications, policy.inputGuards, policy.outputGuards)) {
        if (values.size !in 1..32 || values.any { !validId(it) } || values.distinct().size != values.size) deny(Reason.POLICY_INVALID)
    }
    for (route in policy.routes) {
        if (!validId(route.id) || !validId(route.providerId) || !validId(route.modelId)) deny(Reason.POLICY_INVALID)
        if (route.kind == ProviderKind.LOCAL && route.endpoint != null) deny(Reason.POLICY_INVALID)
        if (route.kind == ProviderKind.CLOUD) {
            if (!policy.allowNetwork || !validEndpoint(route.endpoint)) deny(Reason.POLICY_INVALID)
        }
    }
}
internal fun validEndpoint(endpoint: String?): Boolean = try {
    if (endpoint == null || endpoint.length > 2048) false else URI(endpoint).let {
        it.scheme == "https" && !it.host.isNullOrBlank() && it.userInfo == null && it.fragment == null && it.query == null && (it.port == -1 || it.port in 1..65535)
    }
} catch (_: Exception) { false }
internal class VerifiedPolicy(val policy: Policy, val digest: ByteArray)

/** Pinned-key verification and durable anti-rollback. An invalid/unusable update does not commit state. */
class SignedPolicyVerifier(
    pinnedKeys: Map<String, PublicKey>,
    private val protectedState: EncryptedBlobStore,
    private val clock: EdgeClock = SystemEdgeClock
) {
    private val keys = pinnedKeys.toMap()
    private val anchorWall = clock.wallMillis()
    private val anchorMonotonic = clock.monotonicNanos()
    private var lastWall = 0L
    private var lastMonotonic = clock.monotonicNanos()
    init {
        require(keys.isNotEmpty() && keys.size <= 16 && keys.keys.all(::validId))
        val parameters = java.security.AlgorithmParameters.getInstance("EC").apply { init(java.security.spec.ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        require(keys.values.all { it is ECPublicKey && it.params.curve == parameters.curve && it.params.generator == parameters.generator && it.params.order == parameters.order && it.params.cofactor == parameters.cofactor })
    }
    internal fun verify(bundle: SignedPolicyBundle): VerifiedPolicy {
        try {
            val key = keys[bundle.keyId] ?: deny(Reason.POLICY_INVALID)
            val payload = bundle.payload; val signature = bundle.signature
            if (payload.size !in 1..PolicyCodec.MAX_BYTES || signature.size !in 8..80) deny(Reason.POLICY_INVALID)
            val verifier = Signature.getInstance("SHA256withECDSA"); verifier.initVerify(key); verifier.update(payload)
            if (!verifier.verify(signature)) deny(Reason.POLICY_INVALID)
            val policy = PolicyCodec.decode(payload)
            checkTime(policy)
            return VerifiedPolicy(policy, MessageDigest.getInstance("SHA-256").digest(payload))
        } catch (e: EdgeException) { throw e } catch (_: Exception) { deny(Reason.POLICY_INVALID) }
    }
    @Synchronized internal fun activate(verified: VerifiedPolicy) { stateCheck(verified, commitRevision = true) }
    @Synchronized internal fun checkCurrent(verified: VerifiedPolicy) { stateCheck(verified, commitRevision = false) }
    private fun checkTime(policy: Policy): Long {
        val now = clock.wallMillis()
        if (now < policy.issuedAtMillis) deny(Reason.POLICY_INVALID)
        val elapsed = clock.monotonicNanos() - anchorMonotonic
        if (elapsed < 0) deny(Reason.POLICY_INVALID)
        // A frozen wall clock cannot extend a policy within this process.
        val effectiveNow = maxOf(now, anchorWall + elapsed / 1_000_000)
        if (effectiveNow >= policy.expiresAtMillis) deny(Reason.POLICY_EXPIRED)
        return now
    }
    private fun stateCheck(verified: VerifiedPolicy, commitRevision: Boolean) {
        val now = checkTime(verified.policy)
        val mono = clock.monotonicNanos()
        if (mono < lastMonotonic || now < lastWall) deny(Reason.POLICY_INVALID)
        // Also detect a frozen/regressed wall clock during this process (1 second rounding allowance).
        if (lastWall > 0 && now < lastWall + (mono - lastMonotonic) / 1_000_000 - 1000) deny(Reason.POLICY_INVALID)
        try {
            protectedState.transaction { bytes ->
                var revision = 0L; var highWater = 0L; var digest = ByteArray(0)
                if (bytes != null) DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                    if (input.readInt() != 0x46455331 || bytes.size != 52) deny(Reason.POLICY_INVALID)
                    revision = input.readLong(); highWater = input.readLong(); digest = ByteArray(32); input.readFully(digest)
                    if (revision <= 0 || highWater < 0) deny(Reason.POLICY_INVALID)
                }
                if (now < highWater) deny(Reason.POLICY_INVALID)
                if (verified.policy.revision < revision || (verified.policy.revision == revision && !digest.contentEquals(verified.digest))) deny(Reason.POLICY_ROLLBACK)
                if (!commitRevision && verified.policy.revision != revision) deny(Reason.POLICY_ROLLBACK)
                val updated = encodeBinary { out ->
                    out.writeInt(0x46455331); out.writeLong(verified.policy.revision); out.writeLong(now); out.write(verified.digest)
                }
                updated to Unit
            }
            lastWall = now; lastMonotonic = mono
        } catch (e: EdgeException) { throw e } catch (_: Exception) { deny(Reason.POLICY_INVALID) }
    }
}
