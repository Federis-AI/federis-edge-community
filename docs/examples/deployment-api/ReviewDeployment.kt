package com.federis.edge.examples

import com.federis.edge.*
import com.federis.edge.catalog.*

/** Host obtains signed policy and reviewed artifact independently and executes candidate evaluation in an isolated test app. */
fun reviewDeploymentCandidate(feature: LocalFeature, testedPolicy: Policy, artifact: ModelArtifact, review: ArtifactReviewReference,
    suite: LocalEvaluationSuite, environment: EvaluationEnvironment, reports: List<LocalEvaluationReport>, baseline: LocalDeploymentDraft,
    consentToExport: Boolean): ByteArray? {
    val candidate = LocalDeploymentReview.draft(feature, testedPolicy, artifact, review, suite, environment, reports, baseline.acceptance).draft
        ?: return null
    // This returns an advisory review file only. It cannot activate a policy or ship a model.
    return LocalDeploymentHandoff.exportComparison(baseline, candidate, maxAdditionalLatencyMillis = 500, consent = consentToExport)
}
