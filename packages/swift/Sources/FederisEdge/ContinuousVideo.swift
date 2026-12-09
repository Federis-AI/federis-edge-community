import Foundation

/// An approved observation at a host-supplied video timestamp. No frame bytes are retained.
public struct ScopedVideoObservation: Sendable {
    public let offsetMilliseconds: Int
    public let completion: ApprovedResult
}

/// Bounded sequential analysis of a clip or foreground frame source. The host owns decoding,
/// selection/capture, and actual consent. Each frame travels through the signed image route.
/// Results are withheld until the complete operation succeeds under one policy revision.
public actor ScopedContinuousVideoAnalyzer {
    private let edge: SignedLocalEdge, feature: ScopedLocalMediaFeature, access: any ScopedDocumentAccess
    private var active = false

    public init(edge: SignedLocalEdge, feature: ScopedLocalMediaFeature, access: any ScopedDocumentAccess) throws {
        guard feature.kind == .image else { throw EdgeError.configInvalid }
        self.edge = edge; self.feature = feature; self.access = access
    }

    /// Offsets must be strictly increasing, 0...300,000 ms, at most 64 frames. No frame is
    /// loaded until consent, document authorization and signed route binding are checked.
    /// The deadline is cooperative; the host decoder must return or honor cancellation.
    public func analyze(videoID: String, offsetsMilliseconds: [Int], timeoutMilliseconds: Int = 120_000,
                        consent: @Sendable () async throws -> Bool,
                        load: @Sendable (Int) async throws -> ScopedRGB24Image) async throws -> [ScopedVideoObservation] {
        guard edgeID(videoID), (1...64).contains(offsetsMilliseconds.count),
              offsetsMilliseconds.allSatisfy({ (0...300_000).contains($0) }),
              zip(offsetsMilliseconds, offsetsMilliseconds.dropFirst()).allSatisfy({ $0 < $1 }),
              (1...300_000).contains(timeoutMilliseconds) else { throw EdgeError.configInvalid }
        guard !active else { throw EdgeError.resourceLimit }
        active = true; defer { active = false }
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(timeoutMilliseconds))
        func check() throws {
            guard !Task.isCancelled else { throw EdgeError.cancelled }
            guard ContinuousClock.now < deadline else { throw EdgeError.deadlineExceeded }
        }
        func authorize() async throws {
            try check()
            do {
                guard try await consent(), try await access.allows(videoID, operation: .read) else { throw EdgeError.policyDenied }
            } catch is CancellationError { throw EdgeError.cancelled } catch { throw EdgeError.policyDenied }
            try check()
        }
        try await authorize()
        let binding = try await edge.evaluationBinding(route: feature.route, purpose: feature.purpose, classification: feature.classification)
        guard binding.providerID == feature.provider.id, binding.modelID == feature.provider.model else { throw EdgeError.configInvalid }
        var observations: [ScopedVideoObservation] = [], outputBytes = 0
        for offset in offsetsMilliseconds {
            try await authorize(); try await edge.confirmRevision(binding.policyRevision); try check()
            let frame: ScopedRGB24Image
            do { frame = try await load(offset) }
            catch is CancellationError { throw EdgeError.cancelled } catch { throw EdgeError.providerUnavailable }
            try await authorize(); try await edge.confirmRevision(binding.policyRevision)
            let approved = try await feature.submit(.image(frame), consent: true, edge: edge, expectedRevision: binding.policyRevision)
            guard approved.policyVersion == binding.policyRevision else { throw EdgeError.policyRollback }
            try await authorize(); try await edge.confirmRevision(binding.policyRevision)
            outputBytes += approved.text.utf8.count
            guard outputBytes <= 1_048_576 else { throw EdgeError.resourceLimit }
            observations.append(.init(offsetMilliseconds: offset, completion: approved))
        }
        try await authorize(); try await edge.confirmRevision(binding.policyRevision); try check()
        return observations
    }
}
