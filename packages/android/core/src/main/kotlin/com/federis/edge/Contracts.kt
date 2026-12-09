package com.federis.edge

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.UUID

/** Stable sanitized failure codes; exceptions never carry provider bodies or request text. */
enum class Reason {
    CONFIG_INVALID, POLICY_INVALID, POLICY_EXPIRED, POLICY_ROLLBACK, POLICY_DENIED,
    IDENTITY_UNTRUSTED, GUARD_BLOCKED, GUARD_UNAVAILABLE, NETWORK_FORBIDDEN,
    PROVIDER_UNAVAILABLE, RESOURCE_LIMIT, CANCELLED, DEADLINE_EXCEEDED, AUDIT_UNAVAILABLE, CLOSED
}
class EdgeException(val reason: Reason) : Exception(reason.name)
internal fun deny(reason: Reason): Nothing = throw EdgeException(reason)
enum class ProviderKind { LOCAL, CLOUD }
enum class Assurance { APP_ASSERTED, PLATFORM_VERIFIED, SERVER_VERIFIED }

data class Limits(
    val maxInputBytes: Int = 16_384,
    val maxOutputBytes: Int = 32_768,
    val maxOutputTokens: Int = 512,
    val timeoutMs: Long = 30_000,
    val maxConcurrentRequests: Int = 1,
    val minAvailableMemoryBytes: Long = 0,
    val minBatteryPercent: Int = 0
) {
    internal fun validate() {
        if (maxInputBytes !in 1..1_048_576 || maxOutputBytes !in 1..1_048_576 || maxOutputTokens !in 1..32_768 ||
            timeoutMs !in 1..300_000 || maxConcurrentRequests !in 1..16 || minAvailableMemoryBytes < 0 || minBatteryPercent !in 0..100) deny(Reason.CONFIG_INVALID)
    }
    internal fun narrow(other: Limits) = Limits(
        minOf(maxInputBytes, other.maxInputBytes), minOf(maxOutputBytes, other.maxOutputBytes),
        minOf(maxOutputTokens, other.maxOutputTokens), minOf(timeoutMs, other.timeoutMs),
        minOf(maxConcurrentRequests, other.maxConcurrentRequests), maxOf(minAvailableMemoryBytes, other.minAvailableMemoryBytes),
        maxOf(minBatteryPercent, other.minBatteryPercent)
    )
}

data class Route(val id: String, val providerId: String, val modelId: String, val kind: ProviderKind, val endpoint: String? = null)
data class Policy(
    val revision: Long,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val routes: List<Route>,
    val purposes: Set<String>,
    val classifications: Set<String>,
    val inputGuards: List<String>,
    val outputGuards: List<String>,
    val minimumAssurance: Assurance = Assurance.PLATFORM_VERIFIED,
    val allowNetwork: Boolean = false,
    val limits: Limits = Limits()
)

data class EdgeConfig(
    val defaultRoute: String,
    val allowedRoutes: Set<String>,
    val allowedPurposes: Set<String>,
    val allowedClassifications: Set<String>,
    val offline: Boolean = true,
    val limits: Limits = Limits()
)
data class Request(
    val prompt: String,
    val purpose: String,
    val classification: String,
    val routeId: String? = null,
    val authorizeCloud: Boolean = false
)
/** Resolver owns authentication/classification; app request values cannot elevate these claims. */
data class TrustedContext(val assurance: Assurance, val allowedPurposes: Set<String>, val allowedClassifications: Set<String>)
fun interface ContextResolver { suspend fun resolve(request: Request): TrustedContext }
data class ResourceState(val availableMemoryBytes: Long, val batteryPercent: Int)
fun interface ResourceProbe { suspend fun current(): ResourceState }
interface EdgeClock { fun wallMillis(): Long; fun monotonicNanos(): Long }
object SystemEdgeClock : EdgeClock {
    override fun wallMillis() = System.currentTimeMillis()
    override fun monotonicNanos() = System.nanoTime()
}
sealed interface GuardDecision {
    data object Permit : GuardDecision
    data object Block : GuardDecision
    data class Transform(val text: String) : GuardDecision
}
interface Guardrail { val id: String; suspend fun inspect(text: String, context: TrustedContext): GuardDecision }
data class ProviderDescriptor(val id: String, val modelId: String, val kind: ProviderKind, val endpoint: String? = null)
/** Created by the coordinator only, after mandatory preflight audit acknowledgement. */
class AuthorizedInvocation internal constructor(val input: String, val route: Route, val limits: Limits, val requestId: UUID)
data class ProviderReceipt(val providerId: String, val modelId: String, val outputTokens: Int)
interface ModelProvider {
    val descriptor: ProviderDescriptor
    suspend fun execute(invocation: AuthorizedInvocation, output: OutputSink): ProviderReceipt
}
/** Host decoder runs on a worker inside the request deadline, before final output guards/audit.
 * Must be deterministic, bounded and side-effect free. Failure denies delivery. */
fun interface OutputDecoder { suspend fun decode(text: String): String }
fun interface OutputSink { suspend fun append(chunk: String) }

data class AuditEvent(
    val requestId: UUID, val policyRevision: Long, val providerId: String, val modelId: String,
    val stage: String, val reason: String, val timestampMillis: Long, val elapsedMillis: Long
)
interface AuditStore {
    suspend fun append(event: AuditEvent)
    suspend fun export(consent: Boolean): List<AuditEvent>
    suspend fun close()
}
sealed interface Completion {
    val requestId: UUID
    data class Approved(override val requestId: UUID, val text: String, val policyRevision: Long, val providerId: String, val modelId: String) : Completion
    data class Denied(override val requestId: UUID, val reason: Reason) : Completion
}
data class Evaluation(val allowed: Boolean, val reason: Reason?, val policyRevision: Long?)

/** Metadata only; not a signature, attestation or authorization to invoke a provider. */
data class LocalPolicyEvidence(val revision: Long, val payloadSha256: String)

internal class BoundedOutput(private val maxBytes: Int) : OutputSink {
    private val text = StringBuilder()
    private var bytes = 0
    private var closed = false
    override suspend fun append(chunk: String) {
        currentCoroutineContext().ensureActive()
        synchronized(this) {
            if (closed) deny(Reason.PROVIDER_UNAVAILABLE)
            val size = checkedUtf8Size(chunk, maxBytes)
            if (size > maxBytes - bytes) deny(Reason.RESOURCE_LIMIT)
            text.append(chunk); bytes += size
        }
    }
    @Synchronized fun finish(): String { closed = true; return text.toString() }
    @Synchronized fun discard() { closed = true; text.setLength(0); bytes = 0 }
}
internal fun checkedUtf8Size(text: String, maxBytes: Int): Int {
    if (text.length > maxBytes) deny(Reason.RESOURCE_LIMIT)
    var index = 0
    while (index < text.length) {
        val ch = text[index++]
        if (ch.isHighSurrogate()) {
            if (index == text.length || !text[index++].isLowSurrogate()) deny(Reason.RESOURCE_LIMIT)
        } else if (ch.isLowSurrogate()) deny(Reason.RESOURCE_LIMIT)
    }
    val size = text.toByteArray(Charsets.UTF_8).size
    if (size > maxBytes) deny(Reason.RESOURCE_LIMIT)
    return size
}
