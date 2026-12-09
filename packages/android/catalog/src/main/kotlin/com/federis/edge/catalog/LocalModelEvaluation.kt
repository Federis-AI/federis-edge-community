package com.federis.edge.catalog

import com.federis.edge.*
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Collections
import java.util.UUID

sealed interface EvaluationExpectation {
    data class ExactText(val text: String) : EvaluationExpectation
    data class Denial(val reason: Reason) : EvaluationExpectation
}
data class EvaluationCase(val id: String, val prompt: String, val expected: EvaluationExpectation)

/** Public synthetic inputs only. Digest binds the exact suite; it is not anonymization. */
class LocalEvaluationSuite(val id: String, val version: Int, cases: List<EvaluationCase>) {
    val cases: List<EvaluationCase>
    val digest: String
    init {
        require(isEvaluationId(id) && version > 0 && cases.size in 1..32)
        val snapshot = cases.toList()
        require(snapshot.size in 1..32 && snapshot.map { it.id }.distinct().size == snapshot.size && snapshot.all { isEvaluationId(it.id) } &&
            snapshot.any { it.expected is EvaluationExpectation.ExactText })
        val encoded = ByteArrayOutputStream()
        DataOutputStream(encoded).use { out ->
            out.writeInt(0x46454531); out.writeUTF(id); out.writeInt(version); out.writeInt(snapshot.size)
            fun text(value: String, max: Int) {
                require(value.length <= max)
                val bytes = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(value))
                require(bytes.remaining() <= max)
                out.writeInt(bytes.remaining()); val data = ByteArray(bytes.remaining()); bytes.get(data); out.write(data)
            }
            for (case in snapshot) {
                out.writeUTF(case.id); text(case.prompt, 16_384)
                when (val expected = case.expected) {
                    is EvaluationExpectation.ExactText -> { out.writeByte(0); text(expected.text, 32_768) }
                    is EvaluationExpectation.Denial -> { out.writeByte(1); out.writeUTF(expected.reason.name) }
                }
            }
        }
        digest = MessageDigest.getInstance("SHA-256").digest(encoded.toByteArray()).joinToString("") { "%02x".format(it.toInt() and 255) }
        this.cases = Collections.unmodifiableList(snapshot)
    }
}

enum class EvaluationEvidence { DETERMINISTIC_TEST, HOST_REPORTED_PHYSICAL_MODEL }
/** Host assertion, not device attestation. Use a nonpersonal configuration label, not a device serial. */
data class EvaluationEnvironment(val deviceProfile: String, val runtimeRevision: String,
                                 val modelArtifactSha256: String?, val evidence: EvaluationEvidence) {
    init {
        require(isEvaluationId(deviceProfile) && isEvaluationId(runtimeRevision))
        require(modelArtifactSha256 == null || modelArtifactSha256.matches(Regex("[0-9a-f]{64}")))
        require(evidence != EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL || modelArtifactSha256 != null)
    }
}
enum class EvaluationOutcome { PASSED, FAILED, NOT_RUN }
data class EvaluationCaseResult(val id: String, val outcome: EvaluationOutcome, val elapsedMillis: Long?, val denialReason: Reason?)
class LocalEvaluationReport internal constructor(val suiteId: String, val suiteVersion: Int, val suiteDigest: String,
    val route: Route, val purpose: String, val classification: String, val environment: EvaluationEnvironment, results: List<EvaluationCaseResult>,
    approvedPolicyRevisions: Set<Long>, val verifiedPolicy: LocalPolicyEvidence?) {
    internal constructor(suiteId: String, suiteVersion: Int, suiteDigest: String, route: Route, purpose: String, classification: String,
        environment: EvaluationEnvironment, results: List<EvaluationCaseResult>) : this(suiteId, suiteVersion, suiteDigest, route, purpose, classification, environment, results, emptySet(), null)
    val results: List<EvaluationCaseResult> = Collections.unmodifiableList(results.toList())
    val runId: UUID = UUID.randomUUID()
    val approvedPolicyRevisions: Set<Long> = Collections.unmodifiableSet(approvedPolicyRevisions.toSet())
}

object LocalModelEvaluation {
    /** Full governed completion latency (not raw model throughput). No raw prompt, response or exceptions in result. */
    suspend fun run(edge: FederisEdge, feature: LocalFeature, suite: LocalEvaluationSuite,
                    environment: EvaluationEnvironment, totalTimeoutMs: Long = 120_000): LocalEvaluationReport {
        require(totalTimeoutMs in 1..300_000)
        val results = mutableListOf<EvaluationCaseResult>()
        val approvedRevisions = mutableSetOf<Long>()
        var stablePolicy: LocalPolicyEvidence? = null
        suspend fun evidence(): LocalPolicyEvidence? = try { edge.localPolicyEvidence(feature) } catch (_: EdgeException) { null }
        try {
            withTimeout(totalTimeoutMs) {
                val initialPolicy = evidence()
                for (case in suite.cases) {
                    currentCoroutineContext().ensureActive()
                    val start = System.nanoTime()
                    val result = edge.generate(feature.request(case.prompt))
                    currentCoroutineContext().ensureActive()
                    val elapsed = maxOf(0, (System.nanoTime() - start) / 1_000_000)
                    if (result is Completion.Approved) approvedRevisions += result.policyRevision
                    val pass = when (result) {
                        is Completion.Approved -> result.providerId == feature.route.providerId && result.modelId == feature.route.modelId &&
                            (case.expected as? EvaluationExpectation.ExactText)?.text == result.text
                        is Completion.Denied -> (case.expected as? EvaluationExpectation.Denial)?.reason == result.reason
                    }
                    results += EvaluationCaseResult(case.id, if (pass) EvaluationOutcome.PASSED else EvaluationOutcome.FAILED, elapsed, (result as? Completion.Denied)?.reason)
                }
                val endingPolicy = evidence()
                if (initialPolicy != null && initialPolicy == endingPolicy) stablePolicy = initialPolicy
            }
        } catch (e: TimeoutCancellationException) {
            // Caller-owned cancellation still propagates; only our own timeout yields incomplete evidence.
            currentCoroutineContext().ensureActive()
        }
        results += suite.cases.drop(results.size).map { EvaluationCaseResult(it.id, EvaluationOutcome.NOT_RUN, null, null) }
        return LocalEvaluationReport(suite.id, suite.version, suite.digest, feature.route, feature.purpose, feature.classification, environment, results, approvedRevisions, stablePolicy)
    }
}

enum class RecommendationStatus { NO_EVIDENCE, INCOMPATIBLE, NO_HOST_REPORTED_PHYSICAL_EVIDENCE, NO_QUALIFYING_RESULT, RANKED_HOST_REPORTED }
data class RankedLocalCandidate(val providerId: String, val modelId: String, val runtimeRevision: String, val modelArtifactSha256: String, val worstObservedMillis: Long)
data class LocalRecommendations(val status: RecommendationStatus, val candidates: List<RankedLocalCandidate>)

/** A conservative single-suite shortlist. Never activates a provider, changes policy or downloads a model. */
object LocalEvaluationComparison {
    fun recommend(reports: List<LocalEvaluationReport>, maxCompletionMillis: Long): LocalRecommendations {
        require(reports.size <= 32 && maxCompletionMillis in 1..300_000)
        if (reports.isEmpty()) return LocalRecommendations(RecommendationStatus.NO_EVIDENCE, emptyList())
        val first = reports.first()
        if (reports.any { it.suiteDigest != first.suiteDigest || it.purpose != first.purpose || it.classification != first.classification ||
                it.environment.deviceProfile != first.environment.deviceProfile || it.environment.evidence != first.environment.evidence })
            return LocalRecommendations(RecommendationStatus.INCOMPATIBLE, emptyList())
        if (first.environment.evidence != EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL)
            return LocalRecommendations(RecommendationStatus.NO_HOST_REPORTED_PHYSICAL_EVIDENCE, emptyList())
        val ranked = reports.groupBy { Triple(it.route.providerId to it.route.modelId, it.environment.runtimeRevision, it.environment.modelArtifactSha256!!) }
            .mapNotNull { (identity, runs) ->
                if (runs.any { it.results.isEmpty() || it.results.any { result -> result.outcome != EvaluationOutcome.PASSED || result.elapsedMillis == null || result.elapsedMillis > maxCompletionMillis } }) null
                else RankedLocalCandidate(identity.first.first, identity.first.second, identity.second, identity.third, runs.maxOf { run -> run.results.maxOf { it.elapsedMillis!! } })
            }.sortedWith(compareBy<RankedLocalCandidate> { it.worstObservedMillis }.thenBy { it.providerId }.thenBy { it.modelId }.thenBy { it.runtimeRevision }.thenBy { it.modelArtifactSha256 })
        return LocalRecommendations(if (ranked.isEmpty()) RecommendationStatus.NO_QUALIFYING_RESULT else RecommendationStatus.RANKED_HOST_REPORTED, ranked)
    }
}

private fun isEvaluationId(id: String) = id.matches(Regex("[A-Za-z][A-Za-z0-9_.-]{0,63}"))
