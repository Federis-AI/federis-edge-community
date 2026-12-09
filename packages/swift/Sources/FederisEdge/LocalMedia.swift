import Foundation

public struct ScopedPCM16Audio: Sendable {
    public let bytes: Data
    public init(_ bytes: Data) throws {
        guard (2...480_000).contains(bytes.count), bytes.count.isMultiple(of: 2) else { throw EdgeError.resourceLimit }
        self.bytes = bytes.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: $0.count) }
    }
}
public struct ScopedRGB24Image: Sendable {
    public let width: Int, height: Int, bytes: Data
    public init(width: Int, height: Int, bytes: Data) throws {
        guard (1...1024).contains(width), (1...1024).contains(height), width * height <= 262_144, bytes.count == width * height * 3 else { throw EdgeError.resourceLimit }
        self.width = width; self.height = height; self.bytes = bytes.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: $0.count) }
    }
}
public enum ScopedMediaKind: Sendable { case audio, image }
public enum ScopedMediaAttachment: Sendable { case audio(ScopedPCM16Audio), image(ScopedRGB24Image) }
public struct ScopedMediaText: Sendable {
    public let text: String, outputTokens: Int
    public init(text: String, outputTokens: Int) { self.text = text; self.outputTokens = outputTokens }
}

/// Stage one consented, bounded local attachment. Only the independently registered signed route
/// can consume its random ticket after preflight audit. The binary guard runs before the host runtime.
public struct ScopedLocalMediaFeature: Sendable {
    public let route: String, purpose: String, classification: String, kind: ScopedMediaKind
    private let adapter: MediaTicketProvider
    public var provider: any ScopedLocalProvider { adapter }
    public init(route: String, providerID: String, modelID: String, purpose: String, classification: String, kind: ScopedMediaKind,
                guardMedia: @escaping @Sendable (ScopedMediaAttachment) async throws -> Bool,
                runtime: @escaping @Sendable (ScopedMediaAttachment, ScopedLimits) async throws -> ScopedMediaText) throws {
        guard [route, providerID, modelID, purpose, classification].allSatisfy(edgeID) else { throw EdgeError.configInvalid }
        self.route = route; self.purpose = purpose; self.classification = classification; self.kind = kind
        adapter = MediaTicketProvider(id: providerID, model: modelID, guardMedia: guardMedia, runtime: runtime)
    }
    public func submit(_ attachment: ScopedMediaAttachment, consent: Bool, edge: SignedLocalEdge) async throws -> ApprovedResult {
        try await submit(attachment, consent: consent, edge: edge, expectedRevision: nil)
    }
    func submit(_ attachment: ScopedMediaAttachment, consent: Bool, edge: SignedLocalEdge, expectedRevision: Int?) async throws -> ApprovedResult {
        guard consent else { throw EdgeError.policyDenied }
        switch (kind, attachment) {
        case (.audio, .audio), (.image, .image): break
        default: throw EdgeError.configInvalid
        }
        let ticket = try await adapter.stage(attachment)
        do {
            let approved = try await edge.generateUnderRevision(ticket, purpose: purpose, classification: classification, route: route, expectedRevision: expectedRevision)
            guard await adapter.wasConsumed(ticket) else { throw EdgeError.policyDenied }
            await adapter.clear(ticket); try await edge.confirmRevision(approved.policyVersion); return approved
        } catch { await adapter.clear(ticket); throw error }
    }
}

private actor MediaTicketProvider: ScopedLocalProvider {
    nonisolated let id: String, model: String
    private let guardMedia: @Sendable (ScopedMediaAttachment) async throws -> Bool
    private let runtime: @Sendable (ScopedMediaAttachment, ScopedLimits) async throws -> ScopedMediaText
    private var pending: (String, ScopedMediaAttachment)?, consumed: String?
    init(id: String, model: String, guardMedia: @escaping @Sendable (ScopedMediaAttachment) async throws -> Bool,
         runtime: @escaping @Sendable (ScopedMediaAttachment, ScopedLimits) async throws -> ScopedMediaText) {
        self.id = id; self.model = model; self.guardMedia = guardMedia; self.runtime = runtime
    }
    func stage(_ attachment: ScopedMediaAttachment) throws -> String {
        guard pending == nil, consumed == nil else { throw EdgeError.resourceLimit }
        let ticket = "media.\(UUID().uuidString)"; pending = (ticket, attachment); return ticket
    }
    func wasConsumed(_ ticket: String) -> Bool { consumed == ticket }
    func clear(_ ticket: String) { if pending?.0 == ticket { pending = nil }; if consumed == ticket { consumed = nil } }
    func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
        guard let (ticket, attachment) = pending, ticket == input, consumed == nil else { throw EdgeError.policyDenied }
        pending = nil; consumed = ticket
        let permitted: Bool
        do { permitted = try await guardMedia(attachment) } catch { throw EdgeError.guardUnavailable }
        guard permitted else { throw EdgeError.guardBlocked }
        try Task.checkCancellation()
        let result = try await runtime(attachment, limits)
        try Task.checkCancellation()
        return ScopedResponse(text: result.text, outputTokens: result.outputTokens, provider: id, model: model)
    }
}
