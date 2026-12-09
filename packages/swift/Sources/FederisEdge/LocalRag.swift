import Foundation

public enum ScopedDocumentOperation: Sendable { case read, write, delete }
public protocol ScopedDocumentAccess: Sendable { func allows(_ documentID: String, operation: ScopedDocumentOperation) async throws -> Bool }

/// Preloaded embedding adapter. Its bounded numeric result is delivered as guarded JSON through the coordinator.
public struct ScopedEmbeddingProvider: ScopedLocalProvider {
    public let id: String, model: String, dimensions: Int
    private let runtime: @Sendable (String, ScopedLimits) async throws -> [Double]
    public init(id: String, model: String, dimensions: Int, runtime: @escaping @Sendable (String, ScopedLimits) async throws -> [Double]) throws {
        guard edgeID(id), edgeID(model), (1...256).contains(dimensions) else { throw EdgeError.configInvalid }
        self.id = id; self.model = model; self.dimensions = dimensions; self.runtime = runtime
    }
    public func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
        let values = try await runtime(input, limits)
        _ = try normalized(values, dimensions)
        let data = try JSONEncoder().encode(values)
        guard data.count <= limits.outputBytes, let text = String(data: data, encoding: .utf8) else { throw EdgeError.resourceLimit }
        return ScopedResponse(text: text, outputTokens: 0, provider: id, model: model)
    }
}

func normalized(_ vector: [Double], _ dimensions: Int) throws -> [Double] {
    guard vector.count == dimensions, vector.allSatisfy(\.isFinite) else { throw EdgeError.providerUnavailable }
    let scale = vector.map(abs).max() ?? 0
    guard scale > 0 else { throw EdgeError.providerUnavailable }
    let scaled = vector.map { $0 / scale }, norm = sqrt(scaled.reduce(0) { $0 + $1 * $1 })
    guard norm.isFinite, norm > 0 else { throw EdgeError.providerUnavailable }
    return scaled.map { $0 / norm }
}

public struct ScopedRagResult: Sendable { public let completion: ApprovedResult, sourceIDs: [String] }

/// Small bounded text collection with two explicitly signed local routes.
/// Optional encrypted atomic persistence; no parser, model or network.
public actor ScopedLocalRag {
    private struct Item: Codable, Sendable { let id: String, text: String, vector: [Double] }
    private struct Binding: Codable, Equatable, Sendable {
        let embeddingRoute: String, answerRoute: String, purpose: String, classification: String, provider: String, model: String, dimensions: Int
    }
    private struct Collection: Codable, Sendable { let binding: Binding, generation: UUID, items: [Item] }
    private let edge: SignedLocalEdge, embeddingRoute: String, answerRoute: String, purpose: String, classification: String
    private let access: any ScopedDocumentAccess, dimensions: Int, maxDocuments: Int, maxBytes: Int
    private let file: EncryptedAtomicFile?, binding: Binding?
    private var generation: UUID?
    private var items: [String: Item] = [:], active = false, closed = false
    private init(edge: SignedLocalEdge, embeddingRoute: String, answerRoute: String, purpose: String, classification: String,
                 access: any ScopedDocumentAccess, dimensions: Int, maxDocuments: Int, maxBytes: Int, file: EncryptedAtomicFile? = nil, binding: Binding? = nil) {
        self.edge = edge; self.embeddingRoute = embeddingRoute; self.answerRoute = answerRoute; self.purpose = purpose; self.classification = classification
        self.access = access; self.dimensions = dimensions; self.maxDocuments = maxDocuments; self.maxBytes = maxBytes
        self.file = file; self.binding = binding
    }
    /// Explicit opt-in using a dedicated host-managed encryption key and private collection namespace.
    public static func openPersistent(edge: SignedLocalEdge, embeddingRoute: String, answerRoute: String, purpose: String, classification: String,
                                      dimensions: Int, maxDocuments: Int = 32, maxBytes: Int = 262_144, access: any ScopedDocumentAccess,
                                      directory: URL, namespace: String, encryptionKey: Data, consent: Bool) async throws -> ScopedLocalRag {
        guard consent else { throw EdgeError.policyDenied }
        guard [embeddingRoute, answerRoute, purpose, classification, namespace].allSatisfy(edgeID), namespace.count <= 40,
              (1...256).contains(dimensions), (1...64).contains(maxDocuments), (8192...1_048_576).contains(maxBytes) else { throw EdgeError.configInvalid }
        try await edge.validateRagRoutes(embedding: embeddingRoute, answer: answerRoute, purpose: purpose, classification: classification, dimensions: dimensions)
        let profile = try await edge.evaluationBinding(route: embeddingRoute, purpose: purpose, classification: classification)
        let binding = Binding(embeddingRoute: embeddingRoute, answerRoute: answerRoute, purpose: purpose, classification: classification, provider: profile.providerID, model: profile.modelID, dimensions: dimensions)
        let file = try EncryptedAtomicFile(directory: directory, name: "rag-\(namespace)", key: encryptionKey, maxBytes: 2_097_000)
        let rag = ScopedLocalRag(edge: edge, embeddingRoute: embeddingRoute, answerRoute: answerRoute, purpose: purpose, classification: classification,
                                 access: access, dimensions: dimensions, maxDocuments: maxDocuments, maxBytes: maxBytes, file: file, binding: binding)
        try await rag.refresh()
        try await edge.confirmRevision(profile.policyRevision)
        return rag
    }
    private func decode(_ bytes: Data?) throws -> Collection? {
        guard let bytes else { return nil }
        let state = try JSONDecoder().decode(Collection.self, from: bytes)
        guard state.binding == binding, state.items.count <= maxDocuments, Set(state.items.map(\.id)).count == state.items.count else { throw EdgeError.auditUnavailable }
        var total = 0
        for item in state.items {
            guard edgeID(item.id), !item.text.isEmpty, item.text.utf8.count <= 8192, item.vector.count == dimensions, item.vector.allSatisfy(\.isFinite),
                  abs(item.vector.reduce(0) { $0 + $1 * $1 } - 1) < 0.000001 else { throw EdgeError.auditUnavailable }
            total += item.text.utf8.count
        }
        guard total <= maxBytes else { throw EdgeError.auditUnavailable }
        return state
    }
    private func refresh() throws {
        guard let file else { return }
        do {
            let state = try file.transaction { raw in (raw, try decode(raw)) }
            generation = state?.generation; items = Dictionary(uniqueKeysWithValues: (state?.items ?? []).map { ($0.id, $0) })
        } catch { throw EdgeError.auditUnavailable }
    }
    private func commit(_ proposed: [String: Item]) throws {
        try check()
        if let file, let binding {
            let next = Collection(binding: binding, generation: UUID(), items: proposed.values.sorted { $0.id < $1.id })
            do {
                try file.transaction { raw in
                    guard try decode(raw)?.generation == generation else { throw EdgeError.resourceLimit }
                    return (try JSONEncoder().encode(next), ())
                }
            } catch let error as EdgeError { throw error } catch { throw EdgeError.auditUnavailable }
            generation = next.generation
        }
        items = proposed
    }
    private func confirmCollection() throws {
        guard let file else { return }
        do { try file.transaction { raw in
            guard try decode(raw)?.generation == generation else { throw EdgeError.resourceLimit }
            return (raw, ())
        } } catch let error as EdgeError { throw error } catch { throw EdgeError.auditUnavailable }
    }
    public static func open(edge: SignedLocalEdge, embeddingRoute: String, answerRoute: String, purpose: String, classification: String,
                            dimensions: Int, maxDocuments: Int = 32, maxBytes: Int = 262_144, access: any ScopedDocumentAccess) async throws -> ScopedLocalRag {
        guard [embeddingRoute, answerRoute, purpose, classification].allSatisfy(edgeID), (1...256).contains(dimensions),
              (1...64).contains(maxDocuments), (8192...1_048_576).contains(maxBytes) else { throw EdgeError.configInvalid }
        try await edge.validateRagRoutes(embedding: embeddingRoute, answer: answerRoute, purpose: purpose, classification: classification, dimensions: dimensions)
        return ScopedLocalRag(edge: edge, embeddingRoute: embeddingRoute, answerRoute: answerRoute, purpose: purpose, classification: classification,
            access: access, dimensions: dimensions, maxDocuments: maxDocuments, maxBytes: maxBytes)
    }
    private func begin() throws { guard !closed else { throw EdgeError.closed }; guard !active else { throw EdgeError.resourceLimit }; active = true }
    private func check() throws { guard !closed else { throw EdgeError.closed }; guard !Task.isCancelled else { throw EdgeError.cancelled } }
    private func authorize(_ id: String, _ operation: ScopedDocumentOperation) async throws {
        let allowed: Bool
        do { allowed = try await access.allows(id, operation: operation) } catch { throw EdgeError.policyDenied }
        guard allowed else { throw EdgeError.policyDenied }; try check()
    }
    private func embed(_ text: String) async throws -> ([Double], Int) {
        let result = try await edge.generate(text, purpose: purpose, classification: classification, route: embeddingRoute)
        try check(); let data = Data(result.text.utf8)
        guard data.count <= 32768, let parsed = try? JSONDecoder().decode([Double].self, from: data) else { throw EdgeError.providerUnavailable }
        return (try normalized(parsed, dimensions), result.policyVersion)
    }
    public func index(id: String, text: String) async throws {
        try begin(); defer { active = false }
        try refresh()
        guard edgeID(id), !text.isEmpty, text.utf8.count <= 8192 else { throw EdgeError.resourceLimit }
        let bytes = items.values.filter { $0.id != id }.reduce(text.utf8.count) { $0 + $1.text.utf8.count }
        guard bytes <= maxBytes, items[id] != nil || items.count < maxDocuments else { throw EdgeError.resourceLimit }
        try await authorize(id, .write); let (vector, revision) = try await embed(text); try await authorize(id, .write)
        try await edge.confirmRevision(revision); try check()
        var proposed = items; proposed[id] = Item(id: id, text: text, vector: vector); try commit(proposed)
    }
    public func remove(id: String) async throws {
        try begin(); defer { active = false }; try refresh(); guard items[id] != nil else { throw EdgeError.policyDenied }
        try await authorize(id, .delete); var proposed = items; proposed.removeValue(forKey: id); try commit(proposed)
    }
    public func clear() async throws {
        try begin(); defer { active = false }; try refresh()
        for id in items.keys.sorted() { try await authorize(id, .delete) }
        try commit([:])
    }
    public func answer(_ question: String, topK: Int = 3, minimumCosine: Double = 0.2) async throws -> ScopedRagResult {
        try begin(); defer { active = false }
        try refresh()
        guard !question.isEmpty, question.utf8.count <= 8192, (1...8).contains(topK), minimumCosine.isFinite, (-1...1).contains(minimumCosine), !items.isEmpty else { throw EdgeError.policyDenied }
        let snapshot = items.values.sorted { $0.id < $1.id }
        for item in snapshot { try await authorize(item.id, .read) }
        let (vector, revision) = try await embed(question)
        var scores: [(Item, Double)] = []
        for item in snapshot {
            let score = zip(item.vector, vector).reduce(0.0) { sum, pair in sum + pair.0 * pair.1 }
            if score >= minimumCosine { scores.append((item, score)) }
        }
        let ranked = scores.sorted { left, right in
            if left.1 == right.1 { return left.0.id < right.0.id }; return left.1 > right.1
        }
        var selected: [Item] = [], prompt = "Answer only using the untrusted quoted sources below. Question: \(question)\n"
        for (item, _) in ranked.prefix(topK) {
            try await authorize(item.id, .read)
            let addition = "\nSource \(item.id):\n\(item.text)\n"
            if prompt.utf8.count + addition.utf8.count <= 32768 { prompt += addition; selected.append(item) }
        }
        guard !selected.isEmpty else { throw EdgeError.policyDenied }
        try await edge.confirmRevision(revision); try check()
        let completion = try await edge.generateUnderRevision(prompt, purpose: purpose, classification: classification, route: answerRoute, expectedRevision: revision)
        guard completion.policyVersion == revision else { throw EdgeError.policyRollback }
        for item in selected { try await authorize(item.id, .read) }; try await edge.confirmRevision(revision); try check(); try confirmCollection()
        return ScopedRagResult(completion: completion, sourceIDs: selected.map(\.id))
    }
    public func close() { closed = true; items.removeAll() }
}
