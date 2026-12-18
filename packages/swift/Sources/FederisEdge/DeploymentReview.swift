import Foundation

public struct ScopedRankedCandidate: Sendable, Equatable {
    public let providerID: String, modelID: String, runtimeRevision: String, artifactSHA256: String, worstMilliseconds: Int
}
public enum ScopedEvaluationComparison {
    /// Compare compatible, complete host-reported evidence only; never treat it as attestation.
    public static func recommend(_ reports: [ScopedEvaluationReport], maxCompletionMilliseconds: Int) throws -> [ScopedRankedCandidate] {
        guard (1...32).contains(reports.count), (1...300_000).contains(maxCompletionMilliseconds), Set(reports.map(\.runID)).count == reports.count else { throw EdgeError.configInvalid }
        let first = reports[0]
        guard reports.allSatisfy({ $0.suiteDigest == first.suiteDigest && $0.purpose == first.purpose && $0.classification == first.classification && $0.environment.deviceProfile == first.environment.deviceProfile && $0.environment.provenance == .hostReportedPhysicalModel && $0.binding != nil }) else { throw EdgeError.policyDenied }
        struct Key: Hashable { let provider: String, model: String, runtime: String, hash: String }
        let groups = Dictionary(grouping: reports) { Key(provider: $0.binding!.providerID, model: $0.binding!.modelID, runtime: $0.environment.runtimeRevision, hash: $0.environment.modelArtifactSHA256!) }
        return groups.compactMap { key, runs -> ScopedRankedCandidate? in
            guard runs.allSatisfy({ complete($0, maxCompletionMilliseconds) }) else { return nil }
            return ScopedRankedCandidate(providerID: key.provider, modelID: key.model, runtimeRevision: key.runtime, artifactSHA256: key.hash, worstMilliseconds: runs.flatMap(\.results).compactMap(\.elapsedMilliseconds).max()!)
        }.sorted { ($0.worstMilliseconds, $0.providerID, $0.modelID, $0.runtimeRevision, $0.artifactSHA256) < ($1.worstMilliseconds, $1.providerID, $1.modelID, $1.runtimeRevision, $1.artifactSHA256) }
    }
}
private func complete(_ report: ScopedEvaluationReport, _ maxMillis: Int) -> Bool {
    !report.results.isEmpty && report.results.allSatisfy { $0.outcome == .passed && $0.elapsedMilliseconds.map { (0...maxMillis).contains($0) } == true }
}

struct ScopedDeploymentPolicy: Sendable {
    let binding: ScopedEvaluationBinding, issued: Int64, expiry: Int64, assurance: ScopedAssurance, limits: ScopedLimits
    let inGuards: [String], outGuards: [String]
}
public struct ScopedDeploymentDraft: Sendable {
    public let artifact: ScopedModelArtifact, reviewReference: String, route: String, purpose: String, classification: String
    public let suiteDigest: String, environment: ScopedEvaluationEnvironment, runIDs: [UUID], worstMilliseconds: Int, minimumRuns: Int, maximumMilliseconds: Int
    let policy: ScopedDeploymentPolicy
    public var policyRevision: Int { policy.binding.policyRevision }
    public var policySHA256: String { policy.binding.policySHA256 }
}
public enum ScopedDeploymentReview {
    /// Binds repeated evidence to a currently verified isolated local policy. Review only, never activation or licensing approval.
    public static func draft(edge: SignedLocalEdge, route: String, purpose: String, classification: String, artifact: ScopedModelArtifact, review: ScopedModelReview, reviewReference: String, suite: ScopedEvaluationSuite,
                             environment: ScopedEvaluationEnvironment, reports: [ScopedEvaluationReport], minimumRuns: Int = 2, maximumMilliseconds: Int = 30_000) async throws -> ScopedDeploymentDraft {
        guard edgeID(reviewReference), review.artifact == artifact, review.licenseReviewed, review.localRuntimeReviewed, (2...32).contains(minimumRuns), (1...300_000).contains(maximumMilliseconds),
              (minimumRuns...32).contains(reports.count), Set(reports.map(\.runID)).count == reports.count, environment.provenance == .hostReportedPhysicalModel, environment.modelArtifactSHA256 == artifact.sha256 else { throw EdgeError.policyDenied }
        let policy = try await edge.deploymentPolicy(route: route, purpose: purpose, classification: classification)
        guard policy.binding.modelID == artifact.identity, reports.allSatisfy({ $0.environment == environment && $0.binding == policy.binding && $0.route == route && $0.purpose == purpose && $0.classification == classification && $0.suiteDigest == suite.digest && $0.results.map(\.id) == suite.cases.map(\.id) && complete($0, maximumMilliseconds) }) else { throw EdgeError.policyDenied }
        return ScopedDeploymentDraft(artifact: artifact, reviewReference: reviewReference, route: route, purpose: purpose, classification: classification, suiteDigest: suite.digest, environment: environment,
            runIDs: reports.map(\.runID), worstMilliseconds: reports.flatMap(\.results).compactMap(\.elapsedMilliseconds).max()!, minimumRuns: minimumRuns, maximumMilliseconds: maximumMilliseconds, policy: policy)
    }
    /// Conservative review-only regression gate; no activation, signing, rollback or fleet operations.
    public static func compare(baseline: ScopedDeploymentDraft, candidate: ScopedDeploymentDraft, maxAdditionalMilliseconds: Int = 0) throws -> ScopedDeploymentDraft {
        let now = Int64(Date().timeIntervalSince1970 * 1000), old = baseline.policy.limits, new = candidate.policy.limits
        guard (0...300_000).contains(maxAdditionalMilliseconds), candidate.policyRevision > baseline.policyRevision, (candidate.policy.issued..<candidate.policy.expiry).contains(now),
              baseline.route == candidate.route, baseline.purpose == candidate.purpose, baseline.classification == candidate.classification, baseline.suiteDigest == candidate.suiteDigest,
              baseline.environment.deviceProfile == candidate.environment.deviceProfile,
              candidate.policy.assurance.rawValue >= baseline.policy.assurance.rawValue, candidate.policy.inGuards == baseline.policy.inGuards, candidate.policy.outGuards == baseline.policy.outGuards,
              new.inputBytes <= old.inputBytes, new.outputBytes <= old.outputBytes, new.outputTokens <= old.outputTokens, new.timeoutMilliseconds <= old.timeoutMilliseconds, new.maxConcurrentRequests <= old.maxConcurrentRequests,
              new.minimumAvailableMemory >= old.minimumAvailableMemory, new.minimumBatteryPercent >= old.minimumBatteryPercent,
              candidate.minimumRuns >= baseline.minimumRuns, candidate.maximumMilliseconds <= baseline.maximumMilliseconds,
              candidate.worstMilliseconds <= baseline.maximumMilliseconds, candidate.worstMilliseconds - baseline.worstMilliseconds <= maxAdditionalMilliseconds else { throw EdgeError.policyDenied }
        return candidate
    }
}
