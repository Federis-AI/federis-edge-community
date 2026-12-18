package com.federis.edge.examples

import com.federis.edge.catalog.*
import kotlinx.coroutines.CancellationException

/*
 * Consented rollout handoff for issue #10. See docs/DEPLOYMENT_REVIEW.md.
 *
 * The host has a baseline and a candidate LocalDeploymentDraft, each built from repeated runs on the same physical
 * device profile. Before anything leaves the device, the user sees a metadata-only summary of exactly what the review
 * file binds. Only an explicit "yes" to that summary produces the file, which then goes to a host-chosen destination.
 * Nothing here signs, activates, rolls back or ships a policy or model.
 */

/** Everything the review file identifies, shown to the user before export. No prompts, outputs or personal data. */
data class RolloutHandoffSummary(
    val status: DeploymentRegressionStatus, val deviceProfile: String,
    val baselinePolicyRevision: Long, val candidatePolicyRevision: Long,
    val baselineModelSha256: String, val candidateModelSha256: String,
    val baselineRuntime: String, val candidateRuntime: String,
    val baselineRuns: Int, val candidateRuns: Int
)

/** Explicit user decision for this exact summary, from app UI. Failure counts as "no". */
fun interface RolloutHandoffConsent { suspend fun confirm(summary: RolloutHandoffSummary): Boolean }

/** Host-chosen destination, such as a share sheet or an enterprise review channel. The SDK transfers nothing. */
fun interface RolloutHandoffDestination { suspend fun deliver(reviewFile: ByteArray) }

data class RolloutHandoffOutcome(val status: DeploymentRegressionStatus, val delivered: Boolean)

/**
 * Held regressions are still handed off when the user agrees, so the reviewer sees why a candidate was held.
 * Without consent no review file is produced and the destination is never called.
 */
suspend fun handOffRolloutReview(baseline: LocalDeploymentDraft, candidate: LocalDeploymentDraft, maxAdditionalLatencyMillis: Long,
                                 consent: RolloutHandoffConsent, destination: RolloutHandoffDestination): RolloutHandoffOutcome {
    val status = LocalDeploymentRegression.compare(baseline, candidate, maxAdditionalLatencyMillis).status
    val summary = RolloutHandoffSummary(status, candidate.deviceProfile, baseline.policyRevision, candidate.policyRevision,
        baseline.artifact.sha256, candidate.artifact.sha256, baseline.runtimeRevision, candidate.runtimeRevision,
        baseline.runIds.size, candidate.runIds.size)
    val agreed = try { consent.confirm(summary) } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
    if (!agreed) return RolloutHandoffOutcome(status, delivered = false)
    val file = LocalDeploymentHandoff.exportComparisonIfStatusMatches(
        baseline, candidate, maxAdditionalLatencyMillis, expectedStatus = status, consent = true
    ) ?: return RolloutHandoffOutcome(
        LocalDeploymentRegression.compare(baseline, candidate, maxAdditionalLatencyMillis).status, delivered = false
    )
    destination.deliver(file)
    return RolloutHandoffOutcome(status, delivered = true)
}
