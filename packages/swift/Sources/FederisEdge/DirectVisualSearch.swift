import Foundation

/// Image embeddings are emitted through a separately signed, binary-guarded ticket route.
public struct ScopedImageEmbeddingFeature: Sendable {
    public let dimensions: Int, spaceID: String
    public let media: ScopedLocalMediaFeature
    public var provider: any ScopedLocalProvider { media.provider }
    public init(route: String, providerID: String, modelID: String, purpose: String, classification: String, dimensions: Int, spaceID: String,
                guardImage: @escaping @Sendable (ScopedRGB24Image) async throws -> Bool,
                runtime: @escaping @Sendable (ScopedRGB24Image, ScopedLimits) async throws -> [Double]) throws {
        guard (1...256).contains(dimensions), edgeID(spaceID) else { throw EdgeError.configInvalid }
        self.dimensions = dimensions; self.spaceID = spaceID
        media = try ScopedLocalMediaFeature(route: route, providerID: providerID, modelID: modelID, purpose: purpose, classification: classification, kind: .image, guardMedia: { attachment in
            guard case .image(let image) = attachment else { return false }; return try await guardImage(image)
        }, runtime: { attachment, limits in
            guard case .image(let image) = attachment else { throw EdgeError.configInvalid }
            let values = try await runtime(image, limits); _ = try normalized(values, dimensions)
            let bytes = try JSONEncoder().encode(values); guard bytes.count <= limits.outputBytes else { throw EdgeError.resourceLimit }
            return ScopedMediaText(text: String(decoding: bytes, as: UTF8.self), outputTokens: 0)
        })
    }
}
public struct ScopedVisualHit: Sendable, Equatable { public let id: String, cosine: Double, offsetMilliseconds: Int? }
public struct ScopedVisualInput: Sendable {
    public let id: String, offsetMilliseconds: Int?
    public let load: @Sendable () async throws -> ScopedRGB24Image
    public init(id: String, offsetMilliseconds: Int? = nil, load: @escaping @Sendable () async throws -> ScopedRGB24Image) { self.id = id; self.offsetMilliseconds = offsetMilliseconds; self.load = load }
}

/// Bounded direct image/text vector index with optional encrypted persistence. Host asserts compatible embedding space;
/// no pixels, captions or media library permission are retained. Video is explicit sampled frames.
public actor ScopedDirectVisualIndex {
    private struct Item: Codable, Sendable { let id: String, vector: [Double], offset: Int? }
    private struct Binding: Codable, Equatable, Sendable {
        let textRoute: String, textProvider: String, textModel: String, imageRoute: String, imageProvider: String, imageModel: String, purpose: String, classification: String, space: String, dimensions: Int
    }
    private struct Collection: Codable, Sendable { let binding: Binding, generation: UUID, items: [Item] }
    private let edge: SignedLocalEdge, textRoute: String, image: ScopedImageEmbeddingFeature, access: any ScopedDocumentAccess, capacity: Int
    private var items: [String: Item] = [:], active = false, closed = false
    private let file: EncryptedAtomicFile?, binding: Binding?
    private var generation: UUID?
    private init(edge: SignedLocalEdge, textRoute: String, image: ScopedImageEmbeddingFeature, access: any ScopedDocumentAccess, capacity: Int, file: EncryptedAtomicFile? = nil, binding: Binding? = nil) {
        self.edge = edge; self.textRoute = textRoute; self.image = image; self.access = access; self.capacity = capacity
        self.file = file; self.binding = binding
    }
    public static func open(edge: SignedLocalEdge, textRoute: String, textSpaceID: String, image: ScopedImageEmbeddingFeature, access: any ScopedDocumentAccess, capacity: Int = 128) async throws -> ScopedDirectVisualIndex {
        guard image.spaceID == textSpaceID, (1...512).contains(capacity) else { throw EdgeError.configInvalid }
        try await edge.validateRagRoutes(embedding: textRoute, answer: image.media.route, purpose: image.media.purpose, classification: image.media.classification, dimensions: image.dimensions)
        let binding = try await edge.evaluationBinding(route: image.media.route, purpose: image.media.purpose, classification: image.media.classification)
        guard binding.providerID == image.provider.id, binding.modelID == image.provider.model else { throw EdgeError.configInvalid }
        return ScopedDirectVisualIndex(edge: edge, textRoute: textRoute, image: image, access: access, capacity: capacity)
    }
    public static func openPersistent(edge: SignedLocalEdge, textRoute: String, textSpaceID: String, image: ScopedImageEmbeddingFeature, access: any ScopedDocumentAccess, capacity: Int = 128,
                                      directory: URL, namespace: String, encryptionKey: Data, consent: Bool) async throws -> ScopedDirectVisualIndex {
        guard consent else { throw EdgeError.policyDenied }
        guard image.spaceID == textSpaceID, edgeID(namespace), namespace.count <= 40, (1...256).contains(capacity) else { throw EdgeError.configInvalid }
        try await edge.validateRagRoutes(embedding: textRoute, answer: image.media.route, purpose: image.media.purpose, classification: image.media.classification, dimensions: image.dimensions)
        let first = try await edge.evaluationBinding(route: textRoute, purpose: image.media.purpose, classification: image.media.classification)
        let second = try await edge.evaluationBinding(route: image.media.route, purpose: image.media.purpose, classification: image.media.classification)
        guard first.policyRevision == second.policyRevision, second.providerID == image.provider.id, second.modelID == image.provider.model else { throw EdgeError.configInvalid }
        let binding = Binding(textRoute: textRoute, textProvider: first.providerID, textModel: first.modelID, imageRoute: image.media.route, imageProvider: second.providerID, imageModel: second.modelID, purpose: image.media.purpose, classification: image.media.classification, space: image.spaceID, dimensions: image.dimensions)
        let file = try EncryptedAtomicFile(directory: directory, name: "visual-\(namespace)", key: encryptionKey, maxBytes: 2_097_000)
        let index = ScopedDirectVisualIndex(edge: edge, textRoute: textRoute, image: image, access: access, capacity: capacity, file: file, binding: binding)
        try await index.refresh(); try await edge.confirmRevision(first.policyRevision); return index
    }
    private func decode(_ raw: Data?) throws -> Collection? {
        guard let raw else { return nil }; let state = try JSONDecoder().decode(Collection.self, from: raw)
        guard state.binding == binding, state.items.count <= capacity, Set(state.items.map(\.id)).count == state.items.count,
              state.items.allSatisfy({ edgeID($0.id) && ($0.offset.map { (0...86_400_000).contains($0) } ?? true) && $0.vector.count == image.dimensions && $0.vector.allSatisfy(\.isFinite) && abs($0.vector.reduce(0) { $0 + $1 * $1 } - 1) < 0.000001 }) else { throw EdgeError.auditUnavailable }
        return state
    }
    private func refresh() throws {
        guard let file else { return }
        do { let state = try file.transaction { raw in (raw, try decode(raw)) }; generation = state?.generation; items = Dictionary(uniqueKeysWithValues: (state?.items ?? []).map { ($0.id,$0) }) }
        catch { throw EdgeError.auditUnavailable }
    }
    private func commit(_ proposed: [String: Item]) throws {
        try check()
        if let file, let binding {
            let state = Collection(binding: binding, generation: UUID(), items: proposed.values.sorted { $0.id < $1.id })
            do { try file.transaction { raw in
                guard try decode(raw)?.generation == generation else { throw EdgeError.resourceLimit }; return (try JSONEncoder().encode(state), ())
            } } catch let error as EdgeError { throw error } catch { throw EdgeError.auditUnavailable }
            generation = state.generation
        }
        items = proposed
    }
    private func confirmCollection() throws {
        guard let file else { return }
        do { try file.transaction { raw in guard try decode(raw)?.generation == generation else { throw EdgeError.resourceLimit }; return (raw, ()) } }
        catch let error as EdgeError { throw error } catch { throw EdgeError.auditUnavailable }
    }
    private func check() throws { guard !closed else { throw EdgeError.closed }; guard !Task.isCancelled else { throw EdgeError.cancelled } }
    private func begin(consent: Bool) throws { guard consent else { throw EdgeError.policyDenied }; try check(); guard !active else { throw EdgeError.resourceLimit }; active = true }
    private func authorize(_ id: String, _ operation: ScopedDocumentOperation) async throws {
        let allowed: Bool
        do { allowed = try await access.allows(id, operation: operation) } catch { throw EdgeError.policyDenied }
        guard allowed else { throw EdgeError.policyDenied }; try check()
    }
    private func vector(_ result: ApprovedResult) throws -> [Double] {
        guard result.text.utf8.count <= 32_768, let raw = try? JSONDecoder().decode([Double].self, from: Data(result.text.utf8)) else { throw EdgeError.providerUnavailable }
        return try normalized(raw, image.dimensions)
    }
    /// Atomic batch publication; lazy frame/image loading only under explicit consent and ACL.
    public func indexBatch(_ batch: [ScopedVisualInput], consent: Bool) async throws {
        try begin(consent: consent); defer { active = false }
        try refresh()
        guard (1...32).contains(batch.count), Set(batch.map(\.id)).count == batch.count,
              batch.allSatisfy({ edgeID($0.id) && ($0.offsetMilliseconds.map { (0...86_400_000).contains($0) } ?? true) }),
              Set(items.keys).union(batch.map(\.id)).count <= capacity else { throw EdgeError.resourceLimit }
        var pending: [Item] = []; var revision: Int?
        for entry in batch {
            try await authorize(entry.id, .write)
            let frame: ScopedRGB24Image
            do { frame = try await entry.load() } catch is CancellationError { throw EdgeError.cancelled } catch { throw EdgeError.providerUnavailable }
            try check()
            let approved = try await image.media.submit(.image(frame), consent: true, edge: edge)
            guard revision == nil || revision == approved.policyVersion else { throw EdgeError.policyRollback }; revision = approved.policyVersion
            pending.append(Item(id: entry.id, vector: try vector(approved), offset: entry.offsetMilliseconds)); try await authorize(entry.id, .write)
        }
        for entry in pending { try await authorize(entry.id, .write) }
        try await edge.confirmRevision(revision!); try check(); var proposed = items; for entry in pending { proposed[entry.id] = entry }; try commit(proposed)
    }
    private func search(_ result: ApprovedResult, topK: Int, minimumCosine: Double) async throws -> [ScopedVisualHit] {
        let query = try vector(result); var ranked: [ScopedVisualHit] = []
        for item in items.values.sorted(by: { $0.id < $1.id }) {
            try await authorize(item.id, .read)
            let score = zip(item.vector, query).reduce(0.0) { $0 + $1.0 * $1.1 }; if score >= minimumCosine { ranked.append(ScopedVisualHit(id: item.id, cosine: score, offsetMilliseconds: item.offset)) }
        }
        let hits = Array(ranked.sorted { $0.cosine == $1.cosine ? $0.id < $1.id : $0.cosine > $1.cosine }.prefix(topK))
        for hit in hits { try await authorize(hit.id, .read) }; try await edge.confirmRevision(result.policyVersion); try check(); try confirmCollection(); return hits
    }
    private func validateSearch(_ topK: Int, _ minimumCosine: Double) async throws {
        guard (1...32).contains(topK), minimumCosine.isFinite, (-1...1).contains(minimumCosine), !items.isEmpty else { throw EdgeError.configInvalid }
        for id in items.keys.sorted() { try await authorize(id, .read) }
    }
    public func searchText(_ query: String, consent: Bool, topK: Int = 5, minimumCosine: Double = 0.2) async throws -> [ScopedVisualHit] {
        try begin(consent: consent); defer { active = false }; try refresh(); try await validateSearch(topK, minimumCosine)
        let approved = try await edge.generate(query, purpose: image.media.purpose, classification: image.media.classification, route: textRoute)
        return try await search(approved, topK: topK, minimumCosine: minimumCosine)
    }
    public func searchImage(_ query: ScopedRGB24Image, consent: Bool, topK: Int = 5, minimumCosine: Double = 0.2) async throws -> [ScopedVisualHit] {
        try begin(consent: consent); defer { active = false }; try refresh(); try await validateSearch(topK, minimumCosine)
        let approved = try await image.media.submit(.image(query), consent: true, edge: edge)
        return try await search(approved, topK: topK, minimumCosine: minimumCosine)
    }
    public func clear() async throws {
        try begin(consent: true); defer { active = false }; try refresh(); for id in items.keys.sorted() { try await authorize(id, .delete) }; try check(); try commit([:])
    }
    public func close() { closed = true; items.removeAll() }
}
