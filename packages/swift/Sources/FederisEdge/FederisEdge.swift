import Foundation

public enum EdgeError: String, Error, Sendable {
    case configInvalid, policyInvalid, policyExpired, policyDenied, identityUntrusted
    case guardBlocked, guardUnavailable, providerUnavailable, resourceLimit
    case cancelled, deadlineExceeded, auditUnavailable, policyRollback, closed, networkForbidden
}
public struct Limits: Sendable {
    public let inputBytes: Int, outputBytes: Int, timeoutMilliseconds: Int
    public init(inputBytes: Int = 16384, outputBytes: Int = 32768, timeoutMilliseconds: Int = 30000) {
        self.inputBytes = inputBytes; self.outputBytes = outputBytes; self.timeoutMilliseconds = timeoutMilliseconds
    }
}
public struct Policy: Sendable {
    public let version: Int, expiresAt: Date, provider: String, model: String
    public let purposes: Set<String>, classifications: Set<String>, limits: Limits
    public init(version: Int, expiresAt: Date, provider: String, model: String, purposes: Set<String>, classifications: Set<String>, limits: Limits = Limits()) {
        self.version = version; self.expiresAt = expiresAt; self.provider = provider; self.model = model
        self.purposes = purposes; self.classifications = classifications; self.limits = limits
    }
}
/// Host must verify signature, schema, pinned keys and rollback protection. No permissive default.
public protocol PolicyVerifier: Sendable { func verify(_ bundle: Data) async throws -> Policy }
public protocol IdentityResolver: Sendable { func isTrusted() async throws -> Bool }
public protocol Guard: Sendable { func allows(_ text: String) async throws -> Bool }
/// Host local runtime must not perform networking. Adapter output is buffered and checked.
public protocol LocalProvider: Sendable {
    var id: String { get }; var model: String { get }
    func generate(_ input: String, limits: Limits) async throws -> String
}
public struct AuditEvent: Sendable, Codable, Equatable {
    public let requestID: UUID, policyVersion: Int, provider: String, model: String
    public let stage: String, reason: String, elapsedMilliseconds: Int
    public let timestampMillis: Int64
    public init(requestID: UUID, policyVersion: Int, provider: String, model: String, stage: String, reason: String, elapsedMilliseconds: Int, timestampMillis: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) {
        self.requestID = requestID; self.policyVersion = policyVersion; self.provider = provider; self.model = model
        self.stage = stage; self.reason = reason; self.elapsedMilliseconds = elapsedMilliseconds; self.timestampMillis = timestampMillis
    }
}
/// Success means durable acknowledgement. Host owns encrypted, bounded persistence.
public protocol AuditStore: Sendable { func append(_ event: AuditEvent) async throws }
public protocol ExportableAuditStore: AuditStore { func export(consent: Bool) async throws -> [AuditEvent] }
public struct ApprovedResult: Sendable {
    public let text: String, requestID: UUID, policyVersion: Int
}

public actor FederisEdge {
    private let policy: Policy, provider: any LocalProvider, identity: any IdentityResolver
    private let inputGuard: any Guard, outputGuard: any Guard, audit: any AuditStore
    private var busy = false
    private init(policy: Policy, provider: any LocalProvider, identity: any IdentityResolver, inputGuard: any Guard, outputGuard: any Guard, audit: any AuditStore) {
        self.policy = policy; self.provider = provider; self.identity = identity
        self.inputGuard = inputGuard; self.outputGuard = outputGuard; self.audit = audit
    }
    public static func initialize(bundle: Data, verifier: any PolicyVerifier, provider: any LocalProvider, identity: any IdentityResolver, inputGuard: any Guard, outputGuard: any Guard, audit: any AuditStore) async throws -> FederisEdge {
        let policy: Policy
        do { policy = try await verifier.verify(bundle) } catch { throw EdgeError.policyInvalid }
        guard policy.version > 0, !policy.purposes.isEmpty, !policy.classifications.isEmpty,
              policy.provider == provider.id, policy.model == provider.model,
              policy.limits.inputBytes > 0, policy.limits.outputBytes > 0,
              policy.limits.timeoutMilliseconds > 0, policy.limits.timeoutMilliseconds <= 300000 else { throw EdgeError.configInvalid }
        guard policy.expiresAt > Date() else { throw EdgeError.policyExpired }
        return FederisEdge(policy: policy, provider: provider, identity: identity, inputGuard: inputGuard, outputGuard: outputGuard, audit: audit)
    }
    public func generate(_ input: String, purpose: String, classification: String) async throws -> ApprovedResult {
        guard !busy else { throw EdgeError.resourceLimit }
        busy = true; defer { busy = false }
        let requestID = UUID(), start = ContinuousClock.now
        func check() throws {
            if Task.isCancelled { throw EdgeError.cancelled }
            if start.duration(to: .now) >= .milliseconds(policy.limits.timeoutMilliseconds) { throw EdgeError.deadlineExceeded }
            if policy.expiresAt <= Date() { throw EdgeError.policyExpired }
        }
        func record(_ stage: String, _ reason: String) async throws {
            let elapsed = start.duration(to: .now).components
            let milliseconds = Int(elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000)
            do { try await audit.append(AuditEvent(requestID: requestID, policyVersion: policy.version, provider: policy.provider, model: policy.model, stage: stage, reason: reason, elapsedMilliseconds: milliseconds)) }
            catch { throw EdgeError.auditUnavailable }
        }
        func inspect(_ guardrail: any Guard, _ text: String) async throws {
            let allowed: Bool
            do { allowed = try await guardrail.allows(text) } catch { throw EdgeError.guardUnavailable }
            guard allowed else { throw EdgeError.guardBlocked }
        }
        do {
            try check()
            guard input.utf8.count <= policy.limits.inputBytes else { throw EdgeError.resourceLimit }
            guard policy.purposes.contains(purpose), policy.classifications.contains(classification) else { throw EdgeError.policyDenied }
            let trusted: Bool
            do { trusted = try await identity.isTrusted() } catch { throw EdgeError.identityUntrusted }
            guard trusted else { throw EdgeError.identityUntrusted }
            try await inspect(inputGuard, input)
            try check()
            try await record("preflight", "allowed")
            try check()
            let output: String
            do { output = try await provider.generate(input, limits: policy.limits) }
            catch is CancellationError { throw EdgeError.cancelled }
            catch { throw EdgeError.providerUnavailable }
            try check()
            guard output.utf8.count <= policy.limits.outputBytes else { throw EdgeError.resourceLimit }
            try await inspect(outputGuard, output)
            try check()
            try await record("terminal", "allowed")
            try check()
            return ApprovedResult(text: output, requestID: requestID, policyVersion: policy.version)
        } catch {
            let code = (error as? EdgeError) ?? .providerUnavailable
            try await record("terminal", code.rawValue)
            throw code
        }
    }
}
