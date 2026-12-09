import Foundation

/// Governed host-supplied offline TTS. PCM is withheld until output policy and terminal audit succeed.
public struct ScopedSpeechSynthesisFeature: Sendable {
    public let route: String, purpose: String, classification: String
    private let adapter: SpeechProvider
    public var provider: any ScopedLocalProvider { adapter }
    public init(route: String, providerID: String, modelID: String, purpose: String, classification: String,
                guardAudio: @escaping @Sendable (ScopedPCM16Audio) async throws -> Bool,
                runtime: @escaping @Sendable (String, ScopedLimits) async throws -> ScopedPCM16Audio) throws {
        guard [route, providerID, modelID, purpose, classification].allSatisfy(edgeID) else { throw EdgeError.configInvalid }
        self.route = route; self.purpose = purpose; self.classification = classification
        adapter = SpeechProvider(id: providerID, model: modelID, guardAudio: guardAudio, runtime: runtime)
    }
    public func synthesize(_ text: String, consent: Bool, edge: SignedLocalEdge) async throws -> ScopedPCM16Audio {
        guard consent else { throw EdgeError.policyDenied }
        guard !text.isEmpty, text.utf8.count <= 8192 else { throw EdgeError.resourceLimit }
        let ticket = try await adapter.stage()
        do {
            let approval = try await edge.generate("\(ticket)\n\(text)", purpose: purpose, classification: classification, route: route)
            guard approval.text == "speech-ready" else { throw EdgeError.policyDenied }
            try await edge.confirmRevision(approval.policyVersion)
            let audio = try await adapter.take(ticket)
            try await edge.confirmRevision(approval.policyVersion); return audio
        } catch { await adapter.clear(ticket); throw error }
    }
}

private actor SpeechProvider: ScopedLocalProvider {
    nonisolated let id: String, model: String
    private let guardAudio: @Sendable (ScopedPCM16Audio) async throws -> Bool
    private let runtime: @Sendable (String, ScopedLimits) async throws -> ScopedPCM16Audio
    private var pending: String?, completed: (String, ScopedPCM16Audio)?, consumed = false
    init(id: String, model: String, guardAudio: @escaping @Sendable (ScopedPCM16Audio) async throws -> Bool, runtime: @escaping @Sendable (String, ScopedLimits) async throws -> ScopedPCM16Audio) {
        self.id = id; self.model = model; self.guardAudio = guardAudio; self.runtime = runtime
    }
    func stage() throws -> String {
        guard pending == nil else { throw EdgeError.resourceLimit }; let ticket = "speech.\(UUID().uuidString)"; pending = ticket; consumed = false; return ticket
    }
    func clear(_ ticket: String) { if pending == ticket { pending = nil; completed = nil; consumed = false } }
    func take(_ ticket: String) throws -> ScopedPCM16Audio {
        guard pending == ticket, completed?.0 == ticket, let audio = completed?.1 else { throw EdgeError.policyDenied }
        clear(ticket); return audio
    }
    func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
        guard let ticket = pending, !consumed, input.hasPrefix("\(ticket)\n") else { throw EdgeError.policyDenied }; consumed = true
        let text = String(input.dropFirst(ticket.count + 1)); guard !text.isEmpty, text.utf8.count <= 8192 else { throw EdgeError.resourceLimit }
        let audio = try await runtime(text, limits); try Task.checkCancellation()
        let allowed: Bool
        do { allowed = try await guardAudio(audio) } catch { throw EdgeError.guardUnavailable }
        guard allowed, pending == ticket else { throw EdgeError.guardBlocked }
        try Task.checkCancellation(); completed = (ticket, audio)
        return ScopedResponse(text: "speech-ready", outputTokens: 0, provider: id, model: model)
    }
}
