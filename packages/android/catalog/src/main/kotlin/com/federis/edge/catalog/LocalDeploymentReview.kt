package com.federis.edge.catalog

import com.federis.edge.*
import java.security.MessageDigest
import java.util.Collections
import java.util.UUID

/** Host-owned review assertion for one exact artifact, not a license grant or clearance. */
data class ArtifactReviewReference(val repository: String, val revision: String, val filename: String,
    val sha256: String, val license: String, val reviewReference: String) {
    init {
        validateRepo(repository); validatePath(filename)
        require(revision.matches(Regex("[0-9a-f]{40}")) && sha256.matches(Regex("[0-9a-f]{64}")))
        require(license.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")) && reviewReference.matches(Regex("[A-Za-z][A-Za-z0-9_.-]{0,63}")))
    }
    internal fun matches(artifact: ModelArtifact) = repository == artifact.repository && revision == artifact.revision &&
        filename == artifact.filename && sha256 == artifact.sha256 && license == artifact.license
}

data class DeploymentAcceptance(val minimumRuns: Int = 2, val maxCompletionMillis: Long = 30_000) {
    init { require(minimumRuns in 2..32 && maxCompletionMillis in 1..300_000) }
}

enum class DeploymentReviewStatus { READY_FOR_OWNER_REVIEW, INVALID_POLICY_DRAFT, ARTIFACT_REVIEW_MISMATCH,
    INSUFFICIENT_EVIDENCE, INCOMPATIBLE_EVIDENCE, SYNTHETIC_EVIDENCE, FAILED_EVIDENCE, LATENCY_BUDGET_EXCEEDED }

/** An immutable review-only record; never passed to the inference coordinator as authority. */
class LocalDeploymentDraft internal constructor(val artifact: ArtifactReviewReference, val route: Route, val purpose: String,
    val classification: String, val deviceProfile: String, val runtimeRevision: String, val suiteId: String, val suiteVersion: Int,
    val suiteDigest: String, val acceptance: DeploymentAcceptance, val worstObservedMillis: Long, runIds: List<UUID>, policyPayload: ByteArray) {
    private val payload = policyPayload.copyOf()
    val policyRevision: Long = policy().revision
    val policyIssuedAtMillis: Long = policy().issuedAtMillis
    val policyExpiresAtMillis: Long = policy().expiresAtMillis
    val policyDigest: String = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it.toInt() and 255) }
    val runIds: List<UUID> = Collections.unmodifiableList(runIds.toList())
    val limits: Limits get() = policy().limits
    internal fun policy(): Policy = PolicyCodec.decode(payload)
}

data class DeploymentReviewResult(val status: DeploymentReviewStatus, val draft: LocalDeploymentDraft? = null)

object LocalDeploymentReview {
    /** Pure review; does not verify a signature, inspect files, sign, download, load or activate a policy. */
    fun draft(feature: LocalFeature, proposedPolicy: Policy, artifact: ModelArtifact, artifactReview: ArtifactReviewReference,
        suite: LocalEvaluationSuite, environment: EvaluationEnvironment, reports: List<LocalEvaluationReport>,
        acceptance: DeploymentAcceptance = DeploymentAcceptance()): DeploymentReviewResult {
        fun rejected(status: DeploymentReviewStatus) = DeploymentReviewResult(status)
        val payload = try { PolicyCodec.encode(proposedPolicy) } catch (_: Exception) { return rejected(DeploymentReviewStatus.INVALID_POLICY_DRAFT) }
        val policy = PolicyCodec.decode(payload)
        if (policy.allowNetwork || policy.routes != listOf(feature.route) || policy.purposes != setOf(feature.purpose) ||
            policy.classifications != setOf(feature.classification) || policy.limits != feature.limits ||
            System.currentTimeMillis() !in policy.issuedAtMillis until policy.expiresAtMillis)
            return rejected(DeploymentReviewStatus.INVALID_POLICY_DRAFT)
        if (!artifactReview.matches(artifact) || artifact.identity != feature.route.modelId)
            return rejected(DeploymentReviewStatus.ARTIFACT_REVIEW_MISMATCH)
        if (reports.size !in acceptance.minimumRuns..32) return rejected(DeploymentReviewStatus.INSUFFICIENT_EVIDENCE)
        val evidence = reports.toList()
        if (evidence.size !in acceptance.minimumRuns..32 || evidence.map { it.runId }.distinct().size != evidence.size)
            return rejected(DeploymentReviewStatus.INSUFFICIENT_EVIDENCE)
        if (environment.evidence != EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL || evidence.any { it.environment.evidence != EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL })
            return rejected(DeploymentReviewStatus.SYNTHETIC_EVIDENCE)
        val digest = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it.toInt() and 255) }
        if (environment.modelArtifactSha256 != artifact.sha256 || evidence.any { report ->
                report.environment != environment || report.route != feature.route || report.purpose != feature.purpose || report.classification != feature.classification ||
                report.suiteId != suite.id || report.suiteVersion != suite.version || report.suiteDigest != suite.digest ||
                report.results.map { it.id } != suite.cases.map { it.id } || report.approvedPolicyRevisions != setOf(policy.revision) ||
                report.verifiedPolicy != LocalPolicyEvidence(policy.revision, digest) })
            return rejected(DeploymentReviewStatus.INCOMPATIBLE_EVIDENCE)
        if (evidence.any { report -> report.results.zip(suite.cases).any { (result, case) ->
                result.outcome != EvaluationOutcome.PASSED || result.elapsedMillis == null || result.elapsedMillis < 0 ||
                result.denialReason != (case.expected as? EvaluationExpectation.Denial)?.reason } })
            return rejected(DeploymentReviewStatus.FAILED_EVIDENCE)
        val worst = evidence.maxOf { report -> report.results.maxOf { it.elapsedMillis!! } }
        if (worst > acceptance.maxCompletionMillis) return rejected(DeploymentReviewStatus.LATENCY_BUDGET_EXCEEDED)
        return DeploymentReviewResult(DeploymentReviewStatus.READY_FOR_OWNER_REVIEW, LocalDeploymentDraft(artifactReview, feature.route,
            feature.purpose, feature.classification, environment.deviceProfile, environment.runtimeRevision, suite.id, suite.version,
            suite.digest, acceptance, worst, evidence.map { it.runId }, payload))
    }
}

enum class DeploymentRegressionStatus { READY_FOR_OWNER_REVIEW, MISSING_REVIEW, INCOMPATIBLE_SCOPE, POLICY_REVISION_NOT_INCREASED,
    CANDIDATE_POLICY_NOT_CURRENT, RESTRICTIONS_WEAKENED, ACCEPTANCE_WEAKENED, LATENCY_REGRESSION }

data class DeploymentRegressionResult(val status: DeploymentRegressionStatus, val candidate: LocalDeploymentDraft? = null,
    val observedLatencyDeltaMillis: Long? = null)

/** Compares review drafts only. It cannot mutate an SDK instance or activate/recover a policy. */
object LocalDeploymentRegression {
    fun compare(approved: LocalDeploymentDraft?, candidate: LocalDeploymentDraft?, maxAdditionalLatencyMillis: Long = 0): DeploymentRegressionResult {
        require(maxAdditionalLatencyMillis in 0..300_000)
        fun reject(status: DeploymentRegressionStatus) = DeploymentRegressionResult(status)
        if (approved == null || candidate == null) return reject(DeploymentRegressionStatus.MISSING_REVIEW)
        if (approved.suiteDigest != candidate.suiteDigest || approved.suiteId != candidate.suiteId || approved.suiteVersion != candidate.suiteVersion ||
            approved.deviceProfile != candidate.deviceProfile || approved.route.id != candidate.route.id || approved.purpose != candidate.purpose ||
            approved.classification != candidate.classification) return reject(DeploymentRegressionStatus.INCOMPATIBLE_SCOPE)
        if (candidate.policyRevision <= approved.policyRevision) return reject(DeploymentRegressionStatus.POLICY_REVISION_NOT_INCREASED)
        if (System.currentTimeMillis() !in candidate.policyIssuedAtMillis until candidate.policyExpiresAtMillis)
            return reject(DeploymentRegressionStatus.CANDIDATE_POLICY_NOT_CURRENT)
        val before = approved.policy(); val after = candidate.policy()
        val old = before.limits; val next = after.limits
        if (after.allowNetwork || after.minimumAssurance.ordinal < before.minimumAssurance.ordinal ||
            before.inputGuards != after.inputGuards || before.outputGuards != after.outputGuards ||
            next.maxInputBytes > old.maxInputBytes || next.maxOutputBytes > old.maxOutputBytes || next.maxOutputTokens > old.maxOutputTokens ||
            next.timeoutMs > old.timeoutMs || next.maxConcurrentRequests > old.maxConcurrentRequests ||
            next.minAvailableMemoryBytes < old.minAvailableMemoryBytes || next.minBatteryPercent < old.minBatteryPercent)
            return reject(DeploymentRegressionStatus.RESTRICTIONS_WEAKENED)
        if (candidate.acceptance.minimumRuns < approved.acceptance.minimumRuns || candidate.acceptance.maxCompletionMillis > approved.acceptance.maxCompletionMillis)
            return reject(DeploymentRegressionStatus.ACCEPTANCE_WEAKENED)
        val delta = candidate.worstObservedMillis - approved.worstObservedMillis
        if (delta > maxAdditionalLatencyMillis || candidate.worstObservedMillis > approved.acceptance.maxCompletionMillis)
            return DeploymentRegressionResult(DeploymentRegressionStatus.LATENCY_REGRESSION, observedLatencyDeltaMillis = delta)
        return DeploymentRegressionResult(DeploymentRegressionStatus.READY_FOR_OWNER_REVIEW, candidate, delta)
    }
}
