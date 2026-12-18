package com.federis.edge.catalog

import com.federis.edge.EdgeException
import com.federis.edge.Reason
import com.google.gson.JsonArray
import com.google.gson.JsonObject

/** Bounded metadata-only review artifacts. No file I/O, transfer, signing or activation. */
object LocalDeploymentHandoff {
    const val MAX_BYTES = 16_384

    fun exportDraft(draft: LocalDeploymentDraft, consent: Boolean): ByteArray {
        if (!consent) throw EdgeException(Reason.POLICY_DENIED)
        return envelope("draft").apply { add("draft", metadata(draft)) }.bytes()
    }

    fun exportComparison(approved: LocalDeploymentDraft, candidate: LocalDeploymentDraft,
                         maxAdditionalLatencyMillis: Long, consent: Boolean): ByteArray {
        if (!consent) throw EdgeException(Reason.POLICY_DENIED)
        val result = LocalDeploymentRegression.compare(approved, candidate, maxAdditionalLatencyMillis)
        return comparison(approved, candidate, maxAdditionalLatencyMillis, result)
    }

    /** Returns no file if the result changed while the user was deciding whether to share. */
    fun exportComparisonIfStatusMatches(approved: LocalDeploymentDraft, candidate: LocalDeploymentDraft,
                                        maxAdditionalLatencyMillis: Long, expectedStatus: DeploymentRegressionStatus,
                                        consent: Boolean): ByteArray? {
        if (!consent) throw EdgeException(Reason.POLICY_DENIED)
        val result = LocalDeploymentRegression.compare(approved, candidate, maxAdditionalLatencyMillis)
        if (result.status != expectedStatus) return null
        return comparison(approved, candidate, maxAdditionalLatencyMillis, result)
    }

    private fun comparison(approved: LocalDeploymentDraft, candidate: LocalDeploymentDraft,
                           maxAdditionalLatencyMillis: Long, result: DeploymentRegressionResult): ByteArray {
        return envelope("comparison").apply {
            addProperty("status", result.status.name)
            addProperty("approvedPolicySha256", approved.policyDigest)
            addProperty("candidatePolicySha256", candidate.policyDigest)
            addProperty("maxAdditionalLatencyMillis", maxAdditionalLatencyMillis)
            result.observedLatencyDeltaMillis?.let { addProperty("observedLatencyDeltaMillis", it) }
            result.candidate?.let { add("candidateForOwnerReview", metadata(it)) }
            // Bind both sides: the reviewer sees exactly which model, runtime, policy and device evidence each came from.
            add("approvedBaseline", metadata(approved))
            add("candidateEvidence", metadata(candidate))
            add("identityChanges", JsonArray().apply { identityChanges(approved, candidate).forEach(::add) })
        }.bytes()
    }

    /** Which bound identities differ between baseline and candidate evidence, in a fixed order. */
    private fun identityChanges(approved: LocalDeploymentDraft, candidate: LocalDeploymentDraft): List<String> = buildList {
        if (approved.artifact.sha256 != candidate.artifact.sha256 || approved.artifact.revision != candidate.artifact.revision ||
            approved.artifact.repository != candidate.artifact.repository || approved.artifact.filename != candidate.artifact.filename ||
            approved.route.modelId != candidate.route.modelId) add("model")
        if (approved.runtimeRevision != candidate.runtimeRevision || approved.route.providerId != candidate.route.providerId) add("runtime")
        if (approved.policyDigest != candidate.policyDigest) add("policy")
        if (approved.deviceProfile != candidate.deviceProfile) add("device")
    }

    private fun envelope(kind: String) = JsonObject().apply {
        addProperty("format", "federis-edge-deployment-review-v1")
        addProperty("kind", kind)
        addProperty("reviewOnly", true)
        addProperty("attested", false)
    }

    private fun metadata(draft: LocalDeploymentDraft) = JsonObject().apply {
        addProperty("evidence", EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL.name)
        addProperty("policyRevision", draft.policyRevision); addProperty("policySha256", draft.policyDigest)
        addProperty("policyIssuedAtMillis", draft.policyIssuedAtMillis); addProperty("policyExpiresAtMillis", draft.policyExpiresAtMillis)
        add("artifact", JsonObject().apply {
            addProperty("repository", draft.artifact.repository); addProperty("revision", draft.artifact.revision)
            addProperty("filename", draft.artifact.filename); addProperty("sha256", draft.artifact.sha256)
            addProperty("declaredLicense", draft.artifact.license); addProperty("hostReviewReference", draft.artifact.reviewReference)
        })
        add("scope", JsonObject().apply {
            addProperty("routeId", draft.route.id); addProperty("providerId", draft.route.providerId); addProperty("modelId", draft.route.modelId)
            addProperty("purpose", draft.purpose); addProperty("classification", draft.classification); addProperty("deviceProfile", draft.deviceProfile)
            addProperty("runtimeRevision", draft.runtimeRevision); addProperty("offlineOnly", true)
        })
        add("suite", JsonObject().apply {
            addProperty("id", draft.suiteId); addProperty("version", draft.suiteVersion); addProperty("sha256", draft.suiteDigest)
            addProperty("minimumRuns", draft.acceptance.minimumRuns); addProperty("maxCompletionMillis", draft.acceptance.maxCompletionMillis)
            addProperty("worstObservedMillis", draft.worstObservedMillis)
            add("runIds", JsonArray().apply { draft.runIds.forEach { add(it.toString()) } })
        })
        add("limits", JsonObject().apply {
            val l = draft.limits
            addProperty("maxInputBytes", l.maxInputBytes); addProperty("maxOutputBytes", l.maxOutputBytes); addProperty("maxOutputTokens", l.maxOutputTokens)
            addProperty("timeoutMs", l.timeoutMs); addProperty("maxConcurrentRequests", l.maxConcurrentRequests)
            addProperty("minAvailableMemoryBytes", l.minAvailableMemoryBytes); addProperty("minBatteryPercent", l.minBatteryPercent)
        })
    }

    private fun JsonObject.bytes(): ByteArray = toString().toByteArray(Charsets.UTF_8).also {
        if (it.size > MAX_BYTES) throw EdgeException(Reason.RESOURCE_LIMIT)
    }
}
