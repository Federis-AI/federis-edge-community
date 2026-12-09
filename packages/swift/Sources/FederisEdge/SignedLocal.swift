import Foundation
import CryptoKit

public enum ScopedAssurance: Int, Sendable { case appAsserted = 0, platformVerified = 1, serverVerified = 2 }
public struct ScopedContext: Sendable {
    public let assurance: ScopedAssurance, purposes: Set<String>, classifications: Set<String>
    public init(assurance: ScopedAssurance, purposes: Set<String>, classifications: Set<String>) {
        self.assurance = assurance; self.purposes = purposes; self.classifications = classifications
    }
}
public protocol ScopedIdentityResolver: Sendable { func resolve(purpose: String, classification: String) async throws -> ScopedContext }
public enum ScopedGuardDecision: Sendable { case permit, block, transform(String) }
/// Transformations are available only in the signed coordinator, which rechecks every mandatory guard.
public protocol ScopedTransformingGuard: Guard {
    func inspect(_ text: String, context: ScopedContext) async throws -> ScopedGuardDecision
}
public extension ScopedTransformingGuard {
    func allows(_ text: String) async throws -> Bool { throw EdgeError.guardUnavailable }
}
public struct ScopedLimits: Sendable {
    public let inputBytes: Int, outputBytes: Int, outputTokens: Int, timeoutMilliseconds: Int
    public let minimumAvailableMemory: Int64, minimumBatteryPercent: Int
    public let maxConcurrentRequests: Int
    public init(inputBytes: Int = 16_384, outputBytes: Int = 32_768, outputTokens: Int = 512, timeoutMilliseconds: Int = 30_000,
                minimumAvailableMemory: Int64 = 0, minimumBatteryPercent: Int = 0, maxConcurrentRequests: Int = 1) {
        self.inputBytes = inputBytes; self.outputBytes = outputBytes; self.outputTokens = outputTokens; self.timeoutMilliseconds = timeoutMilliseconds
        self.minimumAvailableMemory = minimumAvailableMemory; self.minimumBatteryPercent = minimumBatteryPercent
        self.maxConcurrentRequests = maxConcurrentRequests
    }
    func validate() throws {
        guard (1...1_048_576).contains(inputBytes), (1...1_048_576).contains(outputBytes), (1...32_768).contains(outputTokens),
              (1...300_000).contains(timeoutMilliseconds), minimumAvailableMemory >= 0, (0...100).contains(minimumBatteryPercent), (1...16).contains(maxConcurrentRequests) else { throw EdgeError.configInvalid }
    }
    func narrowed(by other: ScopedLimits) -> ScopedLimits {
        ScopedLimits(inputBytes: min(inputBytes, other.inputBytes), outputBytes: min(outputBytes, other.outputBytes), outputTokens: min(outputTokens, other.outputTokens),
                     timeoutMilliseconds: min(timeoutMilliseconds, other.timeoutMilliseconds), minimumAvailableMemory: max(minimumAvailableMemory, other.minimumAvailableMemory),
                     minimumBatteryPercent: max(minimumBatteryPercent, other.minimumBatteryPercent), maxConcurrentRequests: min(maxConcurrentRequests, other.maxConcurrentRequests))
    }
}
public struct ScopedLocalConfiguration: Sendable {
    public let allowedRoutes: Set<String>, purposes: Set<String>, classifications: Set<String>, limits: ScopedLimits
    public init(allowedRoutes: Set<String>, purposes: Set<String>, classifications: Set<String>, limits: ScopedLimits = ScopedLimits()) {
        self.allowedRoutes = allowedRoutes; self.purposes = purposes; self.classifications = classifications; self.limits = limits
    }
}
public struct ScopedResources: Sendable {
    public let availableMemory: Int64, batteryPercent: Int
    public init(availableMemory: Int64, batteryPercent: Int) { self.availableMemory = availableMemory; self.batteryPercent = batteryPercent }
}
public protocol ScopedResourceProbe: Sendable { func current() async throws -> ScopedResources }
public struct ScopedResponse: Sendable {
    public let text: String, outputTokens: Int, provider: String, model: String
    public init(text: String, outputTokens: Int, provider: String, model: String) {
        self.text = text; self.outputTokens = outputTokens; self.provider = provider; self.model = model
    }
}
/// Preloaded local adapter; must honor bounds and cancellation, and must not use networking.
public protocol ScopedLocalProvider: Sendable {
    var id: String { get }; var model: String { get }
    func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse
}
public protocol SwiftPolicyClock: Sendable { func wallMillis() -> Int64; func monotonicMillis() -> Int64 }
public struct SystemSwiftPolicyClock: SwiftPolicyClock {
    public init() {}
    public func wallMillis() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
    public func monotonicMillis() -> Int64 { Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000) }
}

/// Exact ASCII subset of Android FEP1/FEBS; no unsupported restrictions are discarded.
struct SignedRouteProfile: Sendable, Equatable { let id: String, provider: String, model: String, endpoint: String? }
struct SignedLocalProfile: Sendable {
    let revision: Int64, issued: Int64, expiry: Int64, routes: [SignedRouteProfile]
    let purposes: Set<String>, classifications: Set<String>, inGuards: [String], outGuards: [String]
    let assurance: ScopedAssurance, limits: ScopedLimits, digest: Data
    let networkAllowed: Bool
}

struct Reader {
    let bytes: Data; var offset = 0
    init(bytes: Data) { self.bytes = bytes.withUnsafeBytes { Data($0) } }
    mutating func take(_ count: Int) throws -> Data {
        guard count >= 0, offset <= bytes.count, count <= bytes.count - offset else { throw EdgeError.policyInvalid }
        defer { offset += count }; return bytes.subdata(in: offset..<(offset + count))
    }
    mutating func number(_ count: Int) throws -> UInt64 { try take(count).reduce(0) { ($0 << 8) | UInt64($1) } }
    mutating func int() throws -> Int { Int(Int32(bitPattern: UInt32(try number(4)))) }
    mutating func long() throws -> Int64 { Int64(bitPattern: try number(8)) }
    mutating func ascii(allowEmpty: Bool = false) throws -> String {
        let length = Int(try number(2)); guard length <= 64 else { throw EdgeError.policyInvalid }
        let raw = try take(length)
        guard let value = String(data: raw, encoding: .ascii), (allowEmpty && value.isEmpty) || edgeID(value) else { throw EdgeError.policyInvalid }
        return value
    }
    mutating func endpoint() throws -> String {
        let length = Int(try number(2)); guard length <= 2048 else { throw EdgeError.policyInvalid }
        guard let value = String(data: try take(length), encoding: .ascii), value.isEmpty || validBrokerEndpoint(value) != nil else { throw EdgeError.policyInvalid }
        return value
    }
    mutating func ids(sorted: Bool) throws -> [String] {
        let count = try int(); guard (1...32).contains(count) else { throw EdgeError.policyInvalid }
        var values: [String] = []; for _ in 0..<count { values.append(try ascii()) }
        guard Set(values).count == values.count, !sorted || values.sorted() == values else { throw EdgeError.policyInvalid }; return values
    }
    func end() throws { guard offset == bytes.count else { throw EdgeError.policyInvalid } }
}

public actor SwiftSignedPolicyVerifier {
    private let keys: [String: P256.Signing.PublicKey], state: any PolicyWatermarkStore, clock: any SwiftPolicyClock
    private let anchorWall: Int64, anchorMono: Int64
    private var lastWall: Int64, lastMono: Int64
    /// Keys are independent X.509 SPKI DER P-256 public keys; never take them from the received bundle.
    public init(pinnedKeys: [String: Data], state: any PolicyWatermarkStore, clock: any SwiftPolicyClock = SystemSwiftPolicyClock()) throws {
        guard (1...16).contains(pinnedKeys.count), pinnedKeys.keys.allSatisfy(edgeID), pinnedKeys.values.allSatisfy({ $0.count <= 256 }) else { throw EdgeError.configInvalid }
        do { keys = try pinnedKeys.mapValues { try P256.Signing.PublicKey(derRepresentation: $0) } }
        catch { throw EdgeError.configInvalid }
        self.state = state; self.clock = clock; anchorWall = clock.wallMillis(); anchorMono = clock.monotonicMillis()
        lastWall = anchorWall; lastMono = anchorMono
        guard anchorWall >= 0, anchorMono >= 0 else { throw EdgeError.policyInvalid }
    }

    func inspect(_ bundle: Data, allowCloud: Bool = false, allowConcurrent: Bool = false) throws -> SignedLocalProfile {
        guard bundle.count <= 65_696 else { throw EdgeError.policyInvalid }
        do {
            var envelope = Reader(bytes: bundle)
            guard try envelope.int() == 0x46454253 else { throw EdgeError.policyInvalid }
            let keyId = try envelope.ascii(), length = try envelope.int()
            guard let key = keys[keyId], (1...65_536).contains(length) else { throw EdgeError.policyInvalid }
            let payload = try envelope.take(length), sigSize = try envelope.int()
            guard (8...80).contains(sigSize) else { throw EdgeError.policyInvalid }
            let sig = try P256.Signing.ECDSASignature(derRepresentation: envelope.take(sigSize)); try envelope.end()
            guard key.isValidSignature(sig, for: payload) else { throw EdgeError.policyInvalid }
            var r = Reader(bytes: payload)
            guard try r.int() == 0x46455031 else { throw EdgeError.policyInvalid }
            let revision = try r.long(), issued = try r.long(), expiry = try r.long()
            let routeCount = try r.int()
            guard revision > 0, issued >= 0, expiry > issued, expiry - issued <= 86_400_000, (1...32).contains(routeCount) else { throw EdgeError.policyInvalid }
            var routes: [SignedRouteProfile] = []
            for _ in 0..<routeCount {
                let route = try r.ascii(), provider = try r.ascii(), model = try r.ascii()
                let kind = try r.int(), endpoint = try r.endpoint()
                guard (kind == 0 && endpoint.isEmpty) || (allowCloud && kind == 1 && !endpoint.isEmpty) else { throw EdgeError.policyInvalid }
                routes.append(SignedRouteProfile(id: route, provider: provider, model: model, endpoint: endpoint.isEmpty ? nil : endpoint))
            }
            let routeIDs = routes.map(\.id)
            guard Set(routeIDs).count == routeIDs.count, routeIDs.sorted() == routeIDs else { throw EdgeError.policyInvalid }
            let purposes = try r.ids(sorted: true), classifications = try r.ids(sorted: true)
            let inGuards = try r.ids(sorted: false), outGuards = try r.ids(sorted: false)
            guard let assurance = ScopedAssurance(rawValue: try r.int()) else { throw EdgeError.policyInvalid }
            let network = try r.number(1)
            guard network == 0 || (allowCloud && network == 1), !routes.contains(where: { $0.endpoint != nil }) || network == 1 else { throw EdgeError.policyInvalid }
            let i = try r.int(), o = try r.int(), tokens = try r.int(), timeout = try r.long(), concurrent = try r.int(), memory = try r.long(), battery = try r.int()
            try r.end()
            guard (1...1_048_576).contains(i), (1...1_048_576).contains(o), (1...32_768).contains(tokens),
                  (1...300_000).contains(timeout), (allowConcurrent ? (1...16).contains(concurrent) : concurrent == 1), memory >= 0, (0...100).contains(battery) else { throw EdgeError.policyInvalid }
            let profile = SignedLocalProfile(revision: revision, issued: issued, expiry: expiry, routes: routes,
                purposes: Set(purposes), classifications: Set(classifications), inGuards: inGuards, outGuards: outGuards, assurance: assurance,
                limits: ScopedLimits(inputBytes: i, outputBytes: o, outputTokens: tokens, timeoutMilliseconds: Int(timeout), minimumAvailableMemory: memory, minimumBatteryPercent: battery, maxConcurrentRequests: concurrent),
                digest: Data(SHA256.hash(data: payload)), networkAllowed: network == 1)
            _ = try currentTime(profile)
            return profile
        } catch let e as EdgeError { throw e } catch { throw EdgeError.policyInvalid }
    }

    private func currentTime(_ profile: SignedLocalProfile) throws -> (Int64, Int64) {
        let wall = clock.wallMillis(), mono = clock.monotonicMillis()
        guard wall >= profile.issued, wall >= lastWall, mono >= lastMono, mono >= anchorMono else { throw EdgeError.policyInvalid }
        let (effective, overflow) = anchorWall.addingReportingOverflow(mono - anchorMono)
        guard !overflow else { throw EdgeError.policyInvalid }
        if max(effective, wall) >= profile.expiry { throw EdgeError.policyExpired }
        return (wall, mono)
    }
    func enforce(_ profile: SignedLocalProfile, activate: Bool) async throws {
        let (wall, mono) = try currentTime(profile)
        do { try await state.check(revision: profile.revision, digest: profile.digest, wallMillis: wall, activate: activate) }
        catch let e as EdgeError where e == .policyRollback { throw e }
        catch { throw EdgeError.policyInvalid }
        lastWall = max(wall, lastWall); lastMono = max(mono, lastMono)
        _ = try currentTime(profile)
    }
    func wallMillis() -> Int64 { clock.wallMillis() }
}

/// Strict signed offline profile. Legacy host-verifier API remains unchanged.
public actor SignedLocalEdge {
    private var profile: SignedLocalProfile
    private let verifier: SwiftSignedPolicyVerifier, providers: [String: any ScopedLocalProvider], defaultRoute: String
    private let configuration: ScopedLocalConfiguration?
    private let identity: any ScopedIdentityResolver, resources: any ScopedResourceProbe, guards: [String: any Guard], audit: any AuditStore
    private var activeRequests = 0, toolActive = false, closed = false, updating = false
    private init(profile: SignedLocalProfile, verifier: SwiftSignedPolicyVerifier, providers: [String: any ScopedLocalProvider], defaultRoute: String, configuration: ScopedLocalConfiguration?,
                 identity: any ScopedIdentityResolver, resources: any ScopedResourceProbe, guards: [String: any Guard], audit: any AuditStore) {
        self.profile = profile; self.verifier = verifier; self.providers = providers; self.defaultRoute = defaultRoute; self.configuration = configuration; self.identity = identity; self.resources = resources; self.guards = guards; self.audit = audit
    }
    public static func initialize(bundle: Data, verifier: SwiftSignedPolicyVerifier, provider: any ScopedLocalProvider,
                                  identity: any ScopedIdentityResolver, resources: any ScopedResourceProbe,
                                  guards: [String: any Guard], audit: any AuditStore) async throws -> SignedLocalEdge {
        let profile = try await verifier.inspect(bundle)
        guard profile.routes.count == 1, let route = profile.routes.first else { throw EdgeError.policyInvalid }
        return try await activate(profile, verifier: verifier, providers: [provider.id: provider], defaultRoute: route.id, configuration: nil, identity: identity, resources: resources, guards: guards, audit: audit)
    }
    /// Bounded local routes only. No cloud fallback, implicit route selection or runtime download.
    public static func initializeRouted(bundle: Data, verifier: SwiftSignedPolicyVerifier, providers: [String: any ScopedLocalProvider], defaultRoute: String,
                                        identity: any ScopedIdentityResolver, resources: any ScopedResourceProbe,
                                        guards: [String: any Guard], audit: any AuditStore, configuration: ScopedLocalConfiguration? = nil) async throws -> SignedLocalEdge {
        let profile = try await verifier.inspect(bundle, allowConcurrent: (configuration?.limits.maxConcurrentRequests ?? 1) > 1)
        return try await activate(profile, verifier: verifier, providers: providers, defaultRoute: defaultRoute, configuration: configuration, identity: identity, resources: resources, guards: guards, audit: audit)
    }
    /// Separate opt-in for a signed network profile; local `generate` still cannot invoke cloud routes.
    public static func initializeNetworkRouted(bundle: Data, verifier: SwiftSignedPolicyVerifier, providers: [String: any ScopedLocalProvider], defaultRoute: String,
                                             identity: any ScopedIdentityResolver, resources: any ScopedResourceProbe, guards: [String: any Guard], audit: any AuditStore,
                                             configuration: ScopedLocalConfiguration? = nil) async throws -> SignedLocalEdge {
        let profile = try await verifier.inspect(bundle, allowCloud: true, allowConcurrent: (configuration?.limits.maxConcurrentRequests ?? 1) > 1)
        guard profile.networkAllowed, profile.routes.contains(where: { $0.endpoint != nil }) else { throw EdgeError.policyInvalid }
        return try await activate(profile, verifier: verifier, providers: providers, defaultRoute: defaultRoute, configuration: configuration, identity: identity, resources: resources, guards: guards, audit: audit)
    }
    private static func matches(_ route: SignedRouteProfile, _ provider: (any ScopedLocalProvider)?) -> Bool {
        guard let provider, provider.id == route.provider, provider.model == route.model else { return false }
        if let endpoint = route.endpoint { return (provider as? ScopedBrokerCloudProvider)?.endpoint == endpoint }
        return !(provider is ScopedBrokerCloudProvider)
    }
    private static func activate(_ profile: SignedLocalProfile, verifier: SwiftSignedPolicyVerifier, providers: [String: any ScopedLocalProvider], defaultRoute: String, configuration: ScopedLocalConfiguration?,
                                 identity: any ScopedIdentityResolver, resources: any ScopedResourceProbe, guards: [String: any Guard], audit: any AuditStore) async throws -> SignedLocalEdge {
        guard profile.routes.contains(where: { $0.id == defaultRoute }), Set(providers.keys) == Set(profile.routes.map(\.provider)),
              profile.routes.allSatisfy({ matches($0, providers[$0.provider]) }),
              guards.keys.allSatisfy(edgeID), Set(profile.inGuards + profile.outGuards).isSubset(of: Set(guards.keys)) else { throw EdgeError.configInvalid }
        if let configuration {
            guard configuration.allowedRoutes.contains(defaultRoute), configuration.allowedRoutes.isSubset(of: Set(profile.routes.map(\.id))),
                  !configuration.purposes.isEmpty, configuration.purposes.isSubset(of: profile.purposes),
                  !configuration.classifications.isEmpty, configuration.classifications.isSubset(of: profile.classifications) else { throw EdgeError.configInvalid }
            try configuration.limits.validate()
        }
        if Task.isCancelled { throw EdgeError.cancelled }
        try await verifier.enforce(profile, activate: true)
        if Task.isCancelled { throw EdgeError.cancelled }
        return SignedLocalEdge(profile: profile, verifier: verifier, providers: providers, defaultRoute: defaultRoute, configuration: configuration, identity: identity, resources: resources, guards: guards, audit: audit)
    }
    public func close() { closed = true }
    func validateRagRoutes(embedding: String, answer: String, purpose: String, classification: String, dimensions: Int) throws {
        guard !closed, !updating, embedding != answer, profile.purposes.contains(purpose), profile.classifications.contains(classification),
              configuration?.allowedRoutes.contains(embedding) != false, configuration?.allowedRoutes.contains(answer) != false,
              configuration?.purposes.contains(purpose) != false, configuration?.classifications.contains(classification) != false,
              let first = profile.routes.first(where: { $0.id == embedding }), let second = profile.routes.first(where: { $0.id == answer }),
              first.endpoint == nil, second.endpoint == nil, first.provider != second.provider, let encoder = providers[first.provider] as? ScopedEmbeddingProvider,
              encoder.dimensions == dimensions else { throw EdgeError.configInvalid }
    }
    func confirmRevision(_ revision: Int) async throws {
        let snapshot = profile
        guard Int(snapshot.revision) == revision else { throw EdgeError.policyRollback }
        try monitorSession(snapshot); try await verifier.enforce(snapshot, activate: false); try monitorSession(snapshot)
        if Task.isCancelled { throw EdgeError.cancelled }
    }
    func evaluationBinding(route: String, purpose: String, classification: String) async throws -> ScopedEvaluationBinding {
        let snapshot = profile
        guard let selected = snapshot.routes.first(where: { $0.id == route }), snapshot.purposes.contains(purpose), snapshot.classifications.contains(classification),
              configuration?.allowedRoutes.contains(route) != false, configuration?.purposes.contains(purpose) != false,
              configuration?.classifications.contains(classification) != false else { throw EdgeError.policyDenied }
        try await confirmRevision(Int(snapshot.revision))
        return ScopedEvaluationBinding(providerID: selected.provider, modelID: selected.model, policyRevision: Int(snapshot.revision),
            policySHA256: snapshot.digest.map { String(format: "%02x", $0) }.joined())
    }
    func deploymentPolicy(route: String, purpose: String, classification: String) async throws -> ScopedDeploymentPolicy {
        let snapshot = profile
        guard !snapshot.networkAllowed, snapshot.routes.count == 1, snapshot.routes.first?.id == route,
              snapshot.purposes == [purpose], snapshot.classifications == [classification] else { throw EdgeError.policyDenied }
        let binding = try await evaluationBinding(route: route, purpose: purpose, classification: classification)
        let limits = configuration.map { snapshot.limits.narrowed(by: $0.limits) } ?? snapshot.limits
        return ScopedDeploymentPolicy(binding: binding, issued: snapshot.issued, expiry: snapshot.expiry, assurance: snapshot.assurance, limits: limits, inGuards: snapshot.inGuards, outGuards: snapshot.outGuards)
    }

    /// Explicit consent and separately enrolled key are required; no upload or retention change.
    public func exportSignedAudit(consent: Bool, scope: String, challenge: Data, pinnedPublicKey: Data,
                                  signer: @Sendable (Data) async throws -> Data) async throws -> Data {
        guard consent else { throw EdgeError.policyDenied }
        guard !closed else { throw EdgeError.closed }
        guard let store = audit as? any ExportableAuditStore else { throw EdgeError.auditUnavailable }
        let events: [AuditEvent]
        do { events = try await store.export(consent: true) } catch { throw EdgeError.auditUnavailable }
        let encoded = try await SwiftAuditSnapshot.sign(events: events, scope: scope, challenge: challenge,
            time: await verifier.wallMillis(), pinnedPublicKey: pinnedPublicKey, signer: signer)
        guard !closed else { throw EdgeError.closed }; guard !Task.isCancelled else { throw EdgeError.cancelled }
        return encoded
    }

    /// Activate a higher signed revision after validating the existing exact local route and guard registry.
    /// An in-flight request never switches to a new policy snapshot. A rejected candidate cannot weaken the active profile.
    public func updatePolicy(_ bundle: Data) async throws {
        guard !closed else { throw EdgeError.closed }
        guard !updating else { throw EdgeError.resourceLimit }
        let candidate = try await verifier.inspect(bundle, allowCloud: profile.networkAllowed, allowConcurrent: (configuration?.limits.maxConcurrentRequests ?? 1) > 1)
        guard !closed else { throw EdgeError.closed }
        guard !updating else { throw EdgeError.resourceLimit }
        guard candidate.revision > profile.revision else { throw EdgeError.policyRollback }
        guard candidate.routes == profile.routes,
              candidate.routes.allSatisfy({ Self.matches($0, providers[$0.provider]) }),
              Set(candidate.inGuards + candidate.outGuards).isSubset(of: Set(guards.keys)) else { throw EdgeError.configInvalid }
        guard !Task.isCancelled else { throw EdgeError.cancelled }
        updating = true; defer { updating = false }
        try await verifier.enforce(candidate, activate: true)
        // The watermark may have durably advanced; do not restore or weaken it on cancellation.
        profile = candidate
        guard !closed else { throw EdgeError.closed }
        if Task.isCancelled { throw EdgeError.cancelled }
    }

    public func generate(_ input: String, purpose: String, classification: String) async throws -> ApprovedResult {
        try await generate(input, purpose: purpose, classification: classification, route: defaultRoute)
    }
    private func monitorSession(_ snapshot: SignedLocalProfile) throws {
        guard !closed else { throw EdgeError.closed }
        guard !updating, profile.digest == snapshot.digest else { throw EdgeError.policyRollback }
    }
    private func executeMonitored(_ provider: any ScopedLocalProvider, _ input: String, _ snapshot: SignedLocalProfile, limits: ScopedLimits, start: ContinuousClock.Instant, cloudRequestID: UUID? = nil) async throws -> ScopedResponse {
        let probe = resources, deadline = start.advanced(by: .milliseconds(limits.timeoutMilliseconds))
        return try await withThrowingTaskGroup(of: ScopedResponse.self) { group in
            group.addTask {
                if let cloudRequestID, let cloud = provider as? ScopedBrokerCloudProvider { return try await cloud.execute(input, requestID: cloudRequestID, limits: limits) }
                return try await provider.generate(input, limits: limits)
            }
            group.addTask {
                try await ContinuousClock().sleep(until: deadline)
                throw EdgeError.deadlineExceeded
            }
            group.addTask {
                while true {
                    try await Task.sleep(for: .milliseconds(100))
                    try await self.monitorSession(snapshot)
                    let observed: ScopedResources
                    do { observed = try await probe.current() }
                    catch is CancellationError { throw EdgeError.resourceLimit }
                    catch { throw EdgeError.resourceLimit }
                    guard observed.availableMemory >= limits.minimumAvailableMemory,
                          (0...100).contains(observed.batteryPercent), observed.batteryPercent >= limits.minimumBatteryPercent else { throw EdgeError.resourceLimit }
                }
            }
            defer { group.cancelAll() }
            guard let response = try await group.next() else { throw EdgeError.providerUnavailable }
            return response
        }
    }
    public func generate(_ input: String, purpose: String, classification: String, route: String) async throws -> ApprovedResult {
        try await generateUnderRevision(input, purpose: purpose, classification: classification, route: route, expectedRevision: nil)
    }
    public func generateCloud(_ input: String, purpose: String, classification: String, route: String, authorize: @escaping @Sendable (ScopedCloudRequest) async throws -> Bool) async throws -> ApprovedResult {
        try await generateUnderRevision(input, purpose: purpose, classification: classification, route: route, expectedRevision: nil, cloudAuthorize: authorize)
    }
    func generateUnderRevision(_ input: String, purpose: String, classification: String, route: String, expectedRevision: Int?, decode: (@Sendable (String) throws -> String)? = nil, cloudAuthorize: (@Sendable (ScopedCloudRequest) async throws -> Bool)? = nil) async throws -> ApprovedResult {
        guard !closed else { throw EdgeError.closed }; guard !toolActive, !updating else { throw EdgeError.resourceLimit }
        let profile = self.profile
        let limits = configuration.map { profile.limits.narrowed(by: $0.limits) } ?? profile.limits
        guard activeRequests < limits.maxConcurrentRequests else { throw EdgeError.resourceLimit }
        if let expectedRevision, expectedRevision != Int(profile.revision) { throw EdgeError.policyRollback }
        let selectedRoute = profile.routes.first(where: { $0.id == route })
        let auditRoute = selectedRoute ?? profile.routes.first(where: { $0.id == defaultRoute })!
        activeRequests += 1; defer { activeRequests -= 1 }
        let id = UUID(), start = ContinuousClock.now
        func check() async throws {
            guard !closed else { throw EdgeError.closed }
            guard !updating, self.profile.digest == profile.digest else { throw EdgeError.policyRollback }
            if Task.isCancelled { throw EdgeError.cancelled }
            if start.duration(to: .now) >= .milliseconds(limits.timeoutMilliseconds) { throw EdgeError.deadlineExceeded }
            try await verifier.enforce(profile, activate: false)
            guard !closed else { throw EdgeError.closed }
            guard !updating, self.profile.digest == profile.digest else { throw EdgeError.policyRollback }
            if Task.isCancelled { throw EdgeError.cancelled }
            if start.duration(to: .now) >= .milliseconds(limits.timeoutMilliseconds) { throw EdgeError.deadlineExceeded }
        }
        func context() async throws -> ScopedContext {
            let claims: ScopedContext
            do { claims = try await identity.resolve(purpose: purpose, classification: classification) }
            catch { throw EdgeError.identityUntrusted }
            guard claims.assurance.rawValue >= profile.assurance.rawValue, claims.purposes.contains(purpose), claims.classifications.contains(classification) else { throw EdgeError.identityUntrusted }
            return claims
        }
        func budget() async throws {
            let observed: ScopedResources
            do { observed = try await resources.current() } catch { throw EdgeError.resourceLimit }
            guard observed.availableMemory >= limits.minimumAvailableMemory, (0...100).contains(observed.batteryPercent), observed.batteryPercent >= limits.minimumBatteryPercent else { throw EdgeError.resourceLimit }
        }
        func inspect(_ ids: [String], _ initial: String, _ claims: ScopedContext, maxBytes: Int) async throws -> String {
            var text = initial, transformations = 0
            while true {
                guard text.utf8.count <= maxBytes else { throw EdgeError.resourceLimit }
                var changed = false
                for key in ids {
                    try await check(); guard let guardrail = guards[key] else { throw EdgeError.guardUnavailable }
                    let decision: ScopedGuardDecision
                    do {
                        if let transforming = guardrail as? any ScopedTransformingGuard { decision = try await transforming.inspect(text, context: claims) }
                        else { decision = try await guardrail.allows(text) ? .permit : .block }
                    } catch { throw EdgeError.guardUnavailable }
                    switch decision {
                    case .block: throw EdgeError.guardBlocked
                    case .permit: break
                    case .transform(let replacement):
                        if !replacement.utf8.elementsEqual(text.utf8) {
                            transformations += 1
                            guard transformations <= 4 else { throw EdgeError.guardBlocked }
                            text = replacement; changed = true
                        }
                    }
                    if changed { break }
                }
                if !changed { return text }
            }
        }
        func record(_ stage: String, _ reason: String) async throws {
            let elapsed = start.duration(to: .now).components
            let ms = Int(elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000)
            do { try await audit.append(AuditEvent(requestID: id, policyVersion: Int(profile.revision), provider: auditRoute.provider, model: auditRoute.model,
                stage: stage, reason: reason, elapsedMilliseconds: ms, timestampMillis: await verifier.wallMillis())) }
            catch { throw EdgeError.auditUnavailable }
        }
        do {
            try await check()
            guard let selectedRoute, let provider = providers[selectedRoute.provider], configuration?.allowedRoutes.contains(route) != false else { throw EdgeError.policyDenied }
            guard profile.purposes.contains(purpose), profile.classifications.contains(classification), configuration?.purposes.contains(purpose) != false,
                  configuration?.classifications.contains(classification) != false else { throw EdgeError.policyDenied }
            if selectedRoute.endpoint == nil { guard cloudAuthorize == nil else { throw EdgeError.policyDenied } }
            else { guard profile.networkAllowed, cloudAuthorize != nil else { throw EdgeError.policyDenied } }
            guard input.utf8.count <= limits.inputBytes else { throw EdgeError.resourceLimit }
            let claims = try await context(); try await budget(); var governedInput = try await inspect(profile.inGuards, input, claims, maxBytes: limits.inputBytes)
            if let endpoint = selectedRoute.endpoint, let cloudAuthorize {
                let allowed: Bool
                do { allowed = try await cloudAuthorize(ScopedCloudRequest(route: route, provider: selectedRoute.provider, model: selectedRoute.model, endpoint: endpoint, purpose: purpose, classification: classification)) }
                catch { throw EdgeError.policyDenied }
                guard allowed else { throw EdgeError.policyDenied }
                try await check(); let renewed = try await context(); try await budget()
                governedInput = try await inspect(profile.inGuards, governedInput, renewed, maxBytes: limits.inputBytes)
            }
            try await check(); try await record("preflight", "allowed"); try await check()
            guard Self.matches(selectedRoute, provider) else { throw EdgeError.policyDenied }
            let response: ScopedResponse
            do { response = try await executeMonitored(provider, governedInput, profile, limits: limits, start: start, cloudRequestID: selectedRoute.endpoint == nil ? nil : id) }
            catch is CancellationError { throw EdgeError.cancelled }
            catch let error as EdgeError { throw error }
            catch { throw EdgeError.providerUnavailable }
            try await check()
            guard response.provider == selectedRoute.provider, response.model == selectedRoute.model, provider.id == selectedRoute.provider, provider.model == selectedRoute.model else { throw EdgeError.policyDenied }
            guard (0...limits.outputTokens).contains(response.outputTokens), response.text.utf8.count <= limits.outputBytes else { throw EdgeError.resourceLimit }
            let postClaims = try await context(); let inspected = try await inspect(profile.outGuards, response.text, postClaims, maxBytes: limits.outputBytes)
            let decoded = try decode?(inspected) ?? inspected
            let governedOutput = decoded.utf8.elementsEqual(inspected.utf8) ? inspected : try await inspect(profile.outGuards, decoded, postClaims, maxBytes: limits.outputBytes); try await budget(); try await check()
            try await record("terminal", "allowed"); try await check()
            return ApprovedResult(text: governedOutput, requestID: id, policyVersion: Int(profile.revision))
        } catch {
            let code = error as? EdgeError ?? .providerUnavailable
            try await record("terminal", code.rawValue); throw code
        }
    }

    /// Called only by the scoped assistant after explicit host action authorization.
    func executeAuthorizedTool(_ approval: ApprovedResult, route: String, purpose: String, classification: String, transcript: String,
                               maxResultBytes: Int, action: @Sendable () async throws -> String) async throws -> String {
        guard !closed, activeRequests == 0, !toolActive, !updating else { throw EdgeError.resourceLimit }
        toolActive = true; defer { toolActive = false }
        let snapshot = profile, limits = configuration.map { profile.limits.narrowed(by: $0.limits) } ?? profile.limits
        guard snapshot.routes.first(where: { $0.id == route })?.endpoint == nil else { throw EdgeError.policyDenied }
        let started = ContinuousClock.now
        let binding = try await evaluationBinding(route: route, purpose: purpose, classification: classification)
        guard binding.policyRevision == approval.policyVersion else { throw EdgeError.policyRollback }
        func eligibility() async throws {
            try await confirmRevision(approval.policyVersion)
            let claims = try await identity.resolve(purpose: purpose, classification: classification)
            let state = try await resources.current()
            guard claims.assurance.rawValue >= snapshot.assurance.rawValue, claims.purposes.contains(purpose), claims.classifications.contains(classification),
                  state.availableMemory >= limits.minimumAvailableMemory, (0...100).contains(state.batteryPercent), state.batteryPercent >= limits.minimumBatteryPercent else { throw EdgeError.policyDenied }
            guard transcript.utf8.count <= limits.inputBytes else { throw EdgeError.resourceLimit }
            for id in snapshot.inGuards {
                guard let guardrail = guards[id] else { throw EdgeError.guardUnavailable }
                if let transforming = guardrail as? any ScopedTransformingGuard {
                    switch try await transforming.inspect(transcript, context: claims) {
                    case .permit: break
                    case .transform(let value) where value.utf8.elementsEqual(transcript.utf8): break
                    default: throw EdgeError.guardBlocked
                    }
                } else { guard try await guardrail.allows(transcript) else { throw EdgeError.guardBlocked } }
            }
            try await confirmRevision(approval.policyVersion)
        }
        func record(_ stage: String, _ reason: String) async throws {
            let elapsed = started.duration(to: .now).components
            let ms = max(0, Int(elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))
            do { try await audit.append(AuditEvent(requestID: approval.requestID, policyVersion: approval.policyVersion, provider: binding.providerID, model: binding.modelID, stage: stage, reason: reason, elapsedMilliseconds: ms, timestampMillis: await verifier.wallMillis())) }
            catch { throw EdgeError.auditUnavailable }
        }
        try await eligibility(); try await record("tool-preflight", "AUTHORIZED"); try await eligibility(); try Task.checkCancellation()
        let value: String
        do { value = try await action(); guard value.utf8.count <= maxResultBytes else { throw EdgeError.resourceLimit }; try Task.checkCancellation() }
        catch {
            let cancelled = Task.isCancelled || error is CancellationError
            try await record("tool-terminal", cancelled ? "CANCELLED" : "FAILED")
            throw cancelled ? EdgeError.cancelled : (error as? EdgeError ?? EdgeError.providerUnavailable)
        }
        try await record("tool-terminal", "COMPLETED"); try await confirmRevision(approval.policyVersion); return value
    }
}
