import Foundation
import CryptoKit
import FederisEdge

private extension Data {
    mutating func i32(_ n: Int) { var number = Int32(n).bigEndian; Swift.withUnsafeBytes(of: &number) { append(contentsOf: $0) } }
    mutating func i64(_ n: Int64) { var number = n.bigEndian; Swift.withUnsafeBytes(of: &number) { append(contentsOf: $0) } }
    mutating func utf(_ text: String) { var size = UInt16(text.utf8.count).bigEndian; Swift.withUnsafeBytes(of: &size) { append(contentsOf: $0) }; append(contentsOf: text.utf8) }
    mutating func ids(_ ids: [String]) { i32(ids.count); for id in ids { utf(id) } }
}

private func policy(revision: Int64 = 1, issued: Int64, expiry: Int64, kind: Int = 0, network: UInt8 = 0,
                    count: Int = 1, purpose: [String] = ["demo"], inGuards: [String] = ["input"], model: String = "fake-model",
                    tokens: Int = 16, assurance: Int = 1, timeout: Int64 = 30_000, memory: Int64 = 100, battery: Int = 10, extraRoute: Bool = false) -> Data {
    var bytes = Data(); bytes.i32(0x46455031); bytes.i64(revision); bytes.i64(issued); bytes.i64(expiry); bytes.i32(extraRoute ? 2 : 1)
    bytes.utf("local"); bytes.utf("fake"); bytes.utf(model); bytes.i32(kind); bytes.utf(kind == 0 ? "" : "https://example.com")
    if extraRoute { bytes.utf("second"); bytes.utf("second-provider"); bytes.utf("second-model"); bytes.i32(0); bytes.utf("") }
    bytes.ids(purpose); bytes.ids(["public"]); bytes.ids(inGuards); bytes.ids(["output"])
    bytes.i32(assurance); bytes.append(network); bytes.i32(16384); bytes.i32(32768); bytes.i32(tokens); bytes.i64(timeout)
    bytes.i32(count); bytes.i64(memory); bytes.i32(battery); return bytes
}
private func envelope(_ payload: Data, _ key: P256.Signing.PrivateKey, id: String = "authority") throws -> Data {
    let signature = try key.signature(for: payload).derRepresentation
    var bytes = Data(); bytes.i32(0x46454253); bytes.utf(id); bytes.i32(payload.count); bytes.append(payload); bytes.i32(signature.count); bytes.append(signature); return bytes
}
private struct Scope: ScopedIdentityResolver {
    let assurance: ScopedAssurance
    func resolve(purpose: String, classification: String) async throws -> ScopedContext { ScopedContext(assurance: assurance, purposes: ["demo"], classifications: ["public"]) }
}
private struct Resources: ScopedResourceProbe {
    var memory: Int64 = 10_000; var battery = 100
    func current() async throws -> ScopedResources { ScopedResources(availableMemory: memory, batteryPercent: battery) }
}
private actor ScopedFake: ScopedLocalProvider {
    nonisolated let id: String, model: String
    var calls = 0
    var inputSeen: String?
    var cancelled = false
    let tokens: Int, reportedModel: String, delay: UInt64
    init(tokens: Int = 1, reportedModel: String? = nil, delay: UInt64 = 0, id: String = "fake", model: String = "fake-model") { self.tokens = tokens; self.reportedModel = reportedModel ?? model; self.delay = delay; self.id = id; self.model = model }
    func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
        calls += 1; inputSeen = input
        if delay > 0 { do { try await Task.sleep(nanoseconds: delay) } catch { cancelled = true; throw error } }
        return ScopedResponse(text: "approved", outputTokens: tokens, provider: id, model: reportedModel)
    }
}
private actor DynamicResources: ScopedResourceProbe {
    var memory: Int64 = 10_000
    func current() async throws -> ScopedResources { ScopedResources(availableMemory: memory, batteryPercent: 100) }
    func reduce() { memory = 0 }
}
private struct TransformGuard: ScopedTransformingGuard {
    let transform: @Sendable (String) -> ScopedGuardDecision
    func inspect(_ text: String, context: ScopedContext) async throws -> ScopedGuardDecision { transform(text) }
}
private actor TestKeyVault: SecureStoreKeyVault {
    var keys: [String: Data] = [:], inserts = 0
    func existingKey(namespace: String) -> Data? { keys[namespace] }
    func insertKey(namespace: String, key: Data) -> Bool {
        guard keys[namespace] == nil else { return false }; keys[namespace] = key; inserts += 1; return true
    }
    func lose(_ namespace: String) { keys.removeValue(forKey: namespace) }
}
private actor MediaProbe {
    var guardCalls = 0, runtimeCalls = 0, allow = true
    func inspect(_ attachment: ScopedMediaAttachment) -> Bool { guardCalls += 1; return allow }
    func execute(_ attachment: ScopedMediaAttachment) -> ScopedMediaText { runtimeCalls += 1; return ScopedMediaText(text: "media result", outputTokens: 2) }
    func deny() { allow = false }
}
private actor VideoFixtureProbe: ScopedDocumentAccess {
    var allowed = true, consented = true, offsets: [Int] = []
    func allows(_ documentID: String, operation: ScopedDocumentOperation) -> Bool { allowed }
    func consent() -> Bool { consented }
    func denyAccess() { allowed = false }
    func revoke() { consented = false }
    func reset() { allowed = true; consented = true; offsets = [] }
    func load(_ offset: Int, revokeAfterLoad: Bool = false) throws -> ScopedRGB24Image {
        offsets.append(offset); if revokeAfterLoad { consented = false }
        return try ScopedRGB24Image(width: 1, height: 1, bytes: Data([1,2,3]))
    }
}
private actor RagProbe: ScopedDocumentAccess {
    var calls = 0, allowed = true
    func allows(_ documentID: String, operation: ScopedDocumentOperation) -> Bool { allowed }
    func embed(_ text: String) -> [Double] { calls += 1; return text.contains("orange") ? [0, 1] : [1, 0] }
    func deny() { allowed = false }
}
private actor ToolFixtureProvider: ScopedLocalProvider {
    nonisolated let id = "fake", model = "fake-model"
    let replies: [String]; var calls = 0
    init(_ replies: [String]) { self.replies = replies }
    func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
        guard calls < replies.count else { throw EdgeError.providerUnavailable }; let text = replies[calls]; calls += 1
        if calls == 2 { precondition(input.contains("TOOL_DATA") && input.contains("47")) }
        return ScopedResponse(text: text, outputTokens: 1, provider: id, model: model)
    }
}
private actor TextSequenceProvider: ScopedLocalProvider {
    nonisolated let id = "fake", model = "fake-model"
    var inputs: [String] = []; let replies: [String]
    init(_ replies: [String]) { self.replies = replies }
    func generate(_ input: String, limits: ScopedLimits) throws -> ScopedResponse {
        guard inputs.count < replies.count else { throw EdgeError.providerUnavailable }
        let text = replies[inputs.count]; inputs.append(input); return ScopedResponse(text: text, outputTokens: 0, provider: id, model: model)
    }
}
private actor ToolProbe { var calls = 0; func invoke(_ call: ScopedToolCall) throws -> String { precondition(call.arguments["item"] == .text("apples")); calls += 1; return "47" } }
private actor ToolAuditGate: AuditStore {
    let failureStage: String
    init(_ stage: String) { failureStage = stage }
    func append(_ event: AuditEvent) throws { if event.stage == failureStage { throw EdgeError.auditUnavailable } }
}
private actor BrokerProbe: ScopedBrokerTransport {
    var calls = 0, credentials = 0, responseText = "cloud answer", responseModel = "fake-model"
    var lastBody = Data()
    func credential() -> ScopedBrokerCredential {
        credentials += 1; return ScopedBrokerCredential(provider: "fake", expiresAtMillis: Int64(Date().timeIntervalSince1970 * 1000) + 60_000, token: "synthetic-not-a-secret")
    }
    func post(endpoint: URL, body: Data, bearerToken: String, timeoutMilliseconds: Int, maxResponseBytes: Int) throws -> Data {
        precondition(endpoint.absoluteString == "https://example.com" && bearerToken == "synthetic-not-a-secret")
        calls += 1; lastBody = body
        var bytes = Data(); bytes.i32(0x46454231); bytes.utf("fake"); bytes.utf(responseModel); bytes.i32(1); bytes.i32(responseText.utf8.count); bytes.append(Data(responseText.utf8)); return bytes
    }
    func change(text: String, model: String = "fake-model") { responseText = text; responseModel = model }
}
private actor ArtifactTransferProbe: ScopedModelDownloadTransport {
    let bytes: Data; var calls = 0
    init(_ bytes: Data) { self.bytes = bytes }
    func transfer(url: URL, to output: FileHandle, maximumBytes: Int64) throws {
        precondition(url.host == "huggingface.co" && maximumBytes == bytes.count); calls += 1; try output.write(contentsOf: bytes)
    }
}
private struct SignedFixture {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("federis-swift-\(UUID().uuidString)", isDirectory: true)
    let signing = P256.Signing.PrivateKey(), encryption = Data(repeating: 19, count: 32)
    var now: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
    func state() throws -> EncryptedPolicyWatermarkStore { try EncryptedPolicyWatermarkStore(directory: dir, namespace: "test", encryptionKey: encryption) }
    func store(limit: Int = 32) throws -> EncryptedLocalAuditStore { try EncryptedLocalAuditStore(directory: dir, namespace: "test", encryptionKey: encryption, maxEvents: limit) }
    func verifier() throws -> SwiftSignedPolicyVerifier { try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": signing.publicKey.derRepresentation], state: state()) }
    func bundle(revision: Int64 = 1, expiresAt: Int64? = nil, tokens: Int = 16) throws -> Data {
        let t = now; return try envelope(policy(revision: revision, issued: t - 100, expiry: expiresAt ?? t + 60_000, tokens: tokens), signing)
    }
    func open(_ bundle: Data, provider: ScopedFake = ScopedFake(), scope: Scope = Scope(assurance: .platformVerified), resources: any ScopedResourceProbe = Resources(), guards: [String: any Guard] = ["input": Check(), "output": Check()], audit: (any AuditStore)? = nil) async throws -> SignedLocalEdge {
        try await SignedLocalEdge.initialize(bundle: bundle, verifier: verifier(), provider: provider, identity: scope, resources: resources, guards: guards, audit: audit ?? store())
    }
    func cleanup() { try? FileManager.default.removeItem(at: dir) }
}

private struct FixtureClock: SwiftPolicyClock {
    func wallMillis() -> Int64 { 1_700_000_001_000 }
    func monotonicMillis() -> Int64 { 1000 }
}

func emitSwiftAuditFixture() async throws {
    let key = P256.Signing.PrivateKey(), challenge = Data((0..<32).map(UInt8.init))
    let event = AuditEvent(requestID: UUID(uuidString: "00112233-4455-6677-8899-AABBCCDDEEFF")!, policyVersion: 7,
        provider: "fake", model: "fake-model", stage: "terminal", reason: "allowed", elapsedMilliseconds: 12, timestampMillis: 1_700_000_000_000)
    let signed = try await SwiftAuditSnapshot.sign(events: [event], scope: "swift-fixture", challenge: challenge, time: 1_700_000_001_000,
        pinnedPublicKey: key.publicKey.derRepresentation) { try key.signature(for: $0).derRepresentation }
    print("FEAS_FIXTURE\t\(key.publicKey.derRepresentation.base64EncodedString())\t\(signed.base64EncodedString())")
}

@MainActor private func continuousVideoChecks() async throws -> Int {
    func denied(_ reason: EdgeError, _ block: () async throws -> Void) async {
        do { try await block(); fatalError("expected video denial") } catch { assertEqual(error as? EdgeError, reason) }
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let probe = MediaProbe(), source = VideoFixtureProbe()
        let feature = try ScopedLocalMediaFeature(route: "local", providerID: "fake", modelID: "fake-model", purpose: "demo", classification: "public", kind: .image,
            guardMedia: { await probe.inspect($0) }, runtime: { value, _ in await probe.execute(value) })
        let edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: feature.provider,
            identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store())
        let video = try ScopedContinuousVideoAnalyzer(edge: edge, feature: feature, access: source)
        let consent: @Sendable () async throws -> Bool = { await source.consent() }
        let load: @Sendable (Int) async throws -> ScopedRGB24Image = { try await source.load($0) }
        await denied(.configInvalid) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,0], consent: consent, load: load) }
        await denied(.configInvalid) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: Array(0...64), consent: consent, load: load) }
        await source.revoke(); await denied(.policyDenied) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0], consent: consent, load: load) }
        assertEqual(await source.offsets, []); assertEqual(await probe.runtimeCalls, 0)
        await source.reset(); await source.denyAccess(); await denied(.policyDenied) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0], consent: consent, load: load) }
        assertEqual(await source.offsets, []); assertEqual(await probe.runtimeCalls, 0)
        await source.reset(); await denied(.policyDenied) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,250], consent: consent, load: { try await source.load($0, revokeAfterLoad: true) }) }
        assertEqual(await source.offsets, [0]); assertEqual(await probe.runtimeCalls, 0)
        await source.reset(); let observations = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,250,500], consent: consent, load: load)
        assertEqual(observations.map(\.offsetMilliseconds), [0,250,500]); assertEqual(observations.map{ $0.completion.text }, ["media result","media result","media result"]); assertEqual(await probe.runtimeCalls, 3)
        await source.reset(); let revision = try f.bundle(revision: 2)
        await denied(.policyRollback) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,250], consent: consent, load: { offset in
            let image = try await source.load(offset); try await edge.updatePolicy(revision); return image
        }) }
        assertEqual(await source.offsets, [0]); assertEqual(await probe.runtimeCalls, 3)
        await source.reset(); await denied(.deadlineExceeded) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,250], timeoutMilliseconds: 20, consent: consent, load: { offset in
            let image = try await source.load(offset); try await Task.sleep(for: .milliseconds(50)); return image
        }) }; assertEqual(await probe.runtimeCalls, 3)
        await source.reset()
        let cancelled = Task { try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,250], consent: consent, load: { offset in
            let image = try await source.load(offset); try await Task.sleep(for: .seconds(5)); return image
        }) }
        for _ in 0..<1000 { if await !source.offsets.isEmpty { break }; try await Task.sleep(for: .milliseconds(1)) }
        cancelled.cancel()
        await denied(.cancelled) { _ = try await cancelled.value }
        assertEqual(await source.offsets, [0]); assertEqual(await probe.runtimeCalls, 3)
        await probe.deny(); await source.reset(); await denied(.guardBlocked) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,250], consent: consent, load: load) }
        assertEqual(await source.offsets, [0]); assertEqual(await probe.runtimeCalls, 3)
        await edge.close(); print("PASS Swift bounded sequential video: order, bounds, consent, ACL, revocation, policy revision, deadline, cancellation and binary denial")
    }
    for failure in ["preflight", "terminal", "output", "revoked-after-runtime"] {
        let f = SignedFixture(); defer { f.cleanup() }; let probe = MediaProbe(), source = VideoFixtureProbe()
        let feature = try ScopedLocalMediaFeature(route: "local", providerID: "fake", modelID: "fake-model", purpose: "demo", classification: "public", kind: .image,
            guardMedia: { await probe.inspect($0) }, runtime: { value, _ in
                let result = await probe.execute(value); if failure == "revoked-after-runtime" { await source.revoke() }; return result
            })
        let edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: feature.provider,
            identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check(allowed: failure != "output")], audit: ToolAuditGate(failure))
        let video = try ScopedContinuousVideoAnalyzer(edge: edge, feature: feature, access: source)
        let reason: EdgeError = failure == "output" ? .guardBlocked : (failure == "revoked-after-runtime" ? .policyDenied : .auditUnavailable)
        await denied(reason) { _ = try await video.analyze(videoID: "clip", offsetsMilliseconds: [0,250], consent: { await source.consent() }, load: { try await source.load($0) }) }
        assertEqual(await source.offsets, [0]); assertEqual(await probe.runtimeCalls, failure == "preflight" ? 0 : 1); await edge.close()
    }
    print("PASS Swift sequential video fail-closed output, revocation after runtime and mandatory audit gates")
    return 2
}

@MainActor func signedLocalChecks(sharedFixturePath: String) async throws -> Int {
    var count = 0
    func denied(_ reason: EdgeError, _ block: () async throws -> Void) async {
        do { try await block(); fatalError("expected denial") } catch { assertEqual(error as? EdgeError, reason) }
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let p = ScopedFake(), bundle = try f.bundle()
        let edge = try await f.open(bundle, provider: p)
        let approved = try await edge.generate("private-prompt", purpose: "demo", classification: "public")
        let store = try f.store(), events = try await store.export(consent: true)
        assertEqual(events.map(\.stage), ["preflight", "terminal"]); precondition(events.allSatisfy { $0.requestID == approved.requestID })
        let cipher = try Data(contentsOf: f.dir.appendingPathComponent("audit-test")); precondition(cipher.range(of: Data("fake-model".utf8)) == nil)
        await denied(.policyDenied) { _ = try await store.export(consent: false) }
        let reopened = try await f.open(bundle); _ = try await reopened.generate("hello", purpose: "demo", classification: "public")
        assertEqual(try await store.export(consent: true).count, 4); count += 1; print("PASS Swift signed profile and encrypted store reopen")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let p = ScopedFake(), t = f.now
        let valid = try f.bundle()
        let bad = valid.dropLast() + Data([valid.last! ^ 1]); await denied(.policyInvalid) { _ = try await f.open(bad, provider: p) }
        let wrong = try envelope(policy(issued: t-1, expiry: t+10000), P256.Signing.PrivateKey()); await denied(.policyInvalid) { _ = try await f.open(wrong, provider: p) }
        for candidate in [policy(issued: t-1, expiry: t+10000, kind: 1, network: 1), policy(issued: t-1, expiry: t+10000, count: 2),
                          policy(issued: t-1, expiry: t+10000, purpose: ["z", "a"]), policy(issued: t-1, expiry: t+10000, inGuards: ["input", "input"]),
                          policy(issued: t-1, expiry: t+10000, purpose: ["demo\n"])] {
            let signed = try envelope(candidate, f.signing); await denied(.policyInvalid) { _ = try await f.open(signed, provider: p) }
        }
        let expired = try envelope(policy(issued: t-1000, expiry: t-1), f.signing)
        await denied(.policyExpired) { _ = try await f.open(expired, provider: p) }
        await denied(.configInvalid) { _ = try await f.open(valid, provider: p, guards: ["input": Check()]) }
        assertEqual(await p.calls, 0); precondition(!FileManager.default.fileExists(atPath: f.dir.appendingPathComponent("policy-test").path))
        count += 1; print("PASS Swift malformed, incompatible and untrusted policy denial")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let old = try f.bundle(), p = ScopedFake(), first = try await f.open(old, provider: p)
        _ = try await f.open(try f.bundle(revision: 2))
        await denied(.policyRollback) { _ = try await first.generate("x", purpose: "demo", classification: "public") }
        await denied(.policyRollback) { _ = try await f.open(old) }
        let t = f.now, changed = try envelope(policy(revision: 2, issued: t-10, expiry: t+60_000, tokens: 15), f.signing)
        await denied(.policyRollback) { _ = try await f.open(changed) }
        assertEqual(await p.calls, 0); count += 1; print("PASS Swift persisted rollback and old active-session denial")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let bundle = try f.bundle(), p = ScopedFake()
        let untrusted = try await f.open(bundle, provider: p, scope: Scope(assurance: .appAsserted))
        await denied(.identityUntrusted) { _ = try await untrusted.generate("x", purpose: "demo", classification: "public") }
        let constrained = try await f.open(bundle, provider: p, resources: Resources(memory: 1))
        await denied(.resourceLimit) { _ = try await constrained.generate("x", purpose: "demo", classification: "public") }
        let blocked = try await f.open(bundle, provider: p, guards: ["input": Check(allowed: false), "output": Check()])
        await denied(.guardBlocked) { _ = try await blocked.generate("x", purpose: "demo", classification: "public") }
        assertEqual(await p.calls, 0)
        let blockedOutput = try await f.open(bundle, provider: p, guards: ["input": Check(), "output": Check(allowed: false)])
        await denied(.guardBlocked) { _ = try await blockedOutput.generate("x", purpose: "demo", classification: "public") }
        assertEqual(await p.calls, 1)
        let tooMany = try await f.open(bundle, provider: ScopedFake(tokens: 17)); await denied(.resourceLimit) { _ = try await tooMany.generate("x", purpose: "demo", classification: "public") }
        let wrongModel = try await f.open(bundle, provider: ScopedFake(reportedModel: "wrong-model")); await denied(.policyDenied) { _ = try await wrongModel.generate("x", purpose: "demo", classification: "public") }
        count += 1; print("PASS Swift signed assurance, resources, guards, token and provider receipt checks")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let p = ScopedFake(), store = try f.store(limit: 1), edge = try await f.open(f.bundle(), provider: p, audit: store)
        await denied(.auditUnavailable) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }; assertEqual(await p.calls, 1)
        await denied(.auditUnavailable) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }; assertEqual(await p.calls, 1)
        var ciphertext = try Data(contentsOf: f.dir.appendingPathComponent("audit-test")); ciphertext[0] ^= 1
        try ciphertext.write(to: f.dir.appendingPathComponent("audit-test")); await denied(.auditUnavailable) { _ = try await store.export(consent: true) }
        count += 1; print("PASS Swift bounded audit queue and ciphertext tamper fail closed")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let p = ScopedFake(delay: 100_000_000), edge = try await f.open(f.bundle(), provider: p)
        let running = Task { try await edge.generate("x", purpose: "demo", classification: "public") }
        while await p.calls == 0 { await Task.yield() }; await edge.close()
        await denied(.closed) { _ = try await running.value }; await denied(.closed) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
        count += 1; print("PASS Swift close suppresses in-flight output")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let p = ScopedFake(), t = f.now
        let bundle = try envelope(policy(issued: t-100, expiry: t+60_000, inGuards: ["input", "transform"]), f.signing)
        let edge = try await f.open(bundle, provider: p, guards: ["input": TransformGuard { $0.contains("blocked") ? .block : .permit },
            "transform": TransformGuard { $0 == "raw" ? .transform("blocked") : $0 == "private" ? .transform("redacted") : .permit },
            "output": TransformGuard { $0 == "approved" ? .transform("safe") : .permit }])
        await denied(.guardBlocked) { _ = try await edge.generate("raw", purpose: "demo", classification: "public") }
        assertEqual(await p.calls, 0)
        assertEqual(try await edge.generate("private", purpose: "demo", classification: "public").text, "safe")
        assertEqual(await p.inputSeen, "redacted")
        let looping = try await f.open(bundle, provider: p, guards: ["input": Check(), "transform": TransformGuard { .transform($0 + "a") }, "output": Check()])
        await denied(.guardBlocked) { _ = try await looping.generate("x", purpose: "demo", classification: "public") }
        assertEqual(await p.calls, 1); count += 1; print("PASS Swift bounded transformations restart all mandatory guards")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let p = ScopedFake(delay: 100_000_000), first = try f.bundle(), edge = try await f.open(first, provider: p)
        let t = f.now, invalid = try envelope(policy(revision: 2, issued: t-1, expiry: t+60_000, inGuards: ["missing"]), f.signing)
        await denied(.configInvalid) { try await edge.updatePolicy(invalid) }
        assertEqual(try await edge.generate("one", purpose: "demo", classification: "public").policyVersion, 1)
        let pending = Task { try await edge.generate("two", purpose: "demo", classification: "public") }
        while await p.calls < 2 { await Task.yield() }
        let second = try f.bundle(revision: 2, tokens: 8); try await edge.updatePolicy(second)
        await denied(.policyRollback) { _ = try await pending.value }
        await denied(.policyRollback) { try await edge.updatePolicy(first) }
        assertEqual(try await edge.generate("three", purpose: "demo", classification: "public").policyVersion, 2)
        count += 1; print("PASS Swift signed update commits higher revision and suppresses old result")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let edge = try await f.open(f.bundle()), key = P256.Signing.PrivateKey()
        let challenge = Data((0..<32).map(UInt8.init)), pub = key.publicKey.derRepresentation
        _ = try await edge.generate("private text", purpose: "demo", classification: "public")
        let bytes = try await edge.exportSignedAudit(consent: true, scope: "swift-fixture", challenge: challenge, pinnedPublicKey: pub) { try key.signature(for: $0).derRepresentation }
        let checked = try SwiftAuditSnapshot.verify(bytes, expectedScope: "swift-fixture", expectedChallenge: challenge, pinnedPublicKey: pub)
        assertEqual(checked.events.map(\.stage), ["preflight", "terminal"]); assertEqual(checked.events.map(\.reason), ["ALLOWED", "ALLOWED"])
        precondition(bytes.range(of: Data("private text".utf8)) == nil)
        await denied(.policyDenied) { _ = try await edge.exportSignedAudit(consent: false, scope: "swift-fixture", challenge: challenge, pinnedPublicKey: pub) { _ in fatalError("signer reached") } }
        await denied(.auditUnavailable) { _ = try SwiftAuditSnapshot.verify(bytes, expectedScope: "other", expectedChallenge: challenge, pinnedPublicKey: pub) }
        await denied(.auditUnavailable) { _ = try SwiftAuditSnapshot.verify(bytes + Data([0]), expectedScope: "swift-fixture", expectedChallenge: challenge, pinnedPublicKey: pub) }
        await denied(.auditUnavailable) { _ = try SwiftAuditSnapshot.verify(bytes, expectedScope: "swift-fixture", expectedChallenge: Data(repeating: 0, count: 32), pinnedPublicKey: pub) }
        let wrong = P256.Signing.PrivateKey()
        await denied(.auditUnavailable) { _ = try await edge.exportSignedAudit(consent: true, scope: "swift-fixture", challenge: challenge, pinnedPublicKey: pub) { try wrong.signature(for: $0).derRepresentation } }
        await edge.close(); await denied(.closed) { _ = try await edge.exportSignedAudit(consent: true, scope: "swift-fixture", challenge: challenge, pinnedPublicKey: pub) { try key.signature(for: $0).derRepresentation } }
        count += 1; print("PASS Swift bounded signed audit export and independent verification")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let vault = TestKeyVault()
        await denied(.auditUnavailable) { _ = try await PlatformSecureStores.open(directory: f.dir, namespace: "vault", vault: vault) }
        let stores = try await PlatformSecureStores.enroll(directory: f.dir, namespace: "vault", vault: vault)
        let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": f.signing.publicKey.derRepresentation], state: stores.policy)
        let edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: verifier, provider: ScopedFake(), identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: stores.audit)
        _ = try await edge.generate("hello", purpose: "demo", classification: "public")
        let reopened = try await PlatformSecureStores.open(directory: f.dir, namespace: "vault", vault: vault)
        assertEqual(try await reopened.audit.export(consent: true).count, 2); assertEqual(await vault.inserts, 1)
        await vault.lose("vault")
        await denied(.auditUnavailable) { _ = try await PlatformSecureStores.open(directory: f.dir, namespace: "vault", vault: vault) }
        await denied(.auditUnavailable) { _ = try await PlatformSecureStores.enroll(directory: f.dir, namespace: "vault", vault: vault) }
        assertEqual(await vault.inserts, 1); count += 1; print("PASS Swift explicit vault enrollment, reopen and missing-key denial (fake vault)")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let t = f.now
        let bundle = try envelope(policy(issued: t-100, expiry: t+60_000, extraRoute: true), f.signing)
        let first = ScopedFake(), second = ScopedFake(id: "second-provider", model: "second-model")
        await denied(.policyInvalid) { _ = try await f.open(bundle, provider: first) }
        let verifier = try f.verifier(), store = try f.store(), guards: [String: any Guard] = ["input": Check(), "output": Check()]
        await denied(.configInvalid) { _ = try await SignedLocalEdge.initializeRouted(bundle: bundle, verifier: verifier, providers: ["fake": first], defaultRoute: "local", identity: Scope(assurance: .platformVerified), resources: Resources(), guards: guards, audit: store) }
        let edge = try await SignedLocalEdge.initializeRouted(bundle: bundle, verifier: verifier, providers: ["fake": first, "second-provider": second], defaultRoute: "local", identity: Scope(assurance: .platformVerified), resources: Resources(), guards: guards, audit: store)
        await denied(.policyDenied) { _ = try await edge.generate("x", purpose: "demo", classification: "public", route: "other") }
        assertEqual(await first.calls, 0); assertEqual(await second.calls, 0)
        _ = try await edge.generate("x", purpose: "demo", classification: "public", route: "second")
        assertEqual(await first.calls, 0); assertEqual(await second.calls, 1)
        _ = try await edge.generate("x", purpose: "demo", classification: "public")
        assertEqual(await first.calls, 1); assertEqual(try await store.export(consent: true).filter { $0.reason == "allowed" }.map(\.provider), ["second-provider", "second-provider", "fake", "fake"])
        let confined = try await SignedLocalEdge.initializeRouted(bundle: bundle, verifier: verifier, providers: ["fake": first, "second-provider": second], defaultRoute: "local", identity: Scope(assurance: .platformVerified), resources: Resources(), guards: guards, audit: store,
            configuration: ScopedLocalConfiguration(allowedRoutes: ["local"], purposes: ["demo"], classifications: ["public"], limits: ScopedLimits(inputBytes: 2)))
        await denied(.policyDenied) { _ = try await confined.generate("x", purpose: "demo", classification: "public", route: "second") }
        await denied(.resourceLimit) { _ = try await confined.generate("long", purpose: "demo", classification: "public") }
        assertEqual(await first.calls, 1); assertEqual(await second.calls, 1)
        count += 1; print("PASS Swift explicitly routed multi-provider signed local profile")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let t = f.now
        // Leave time for simulator scheduling and signed preflight before testing in-flight cancellation.
        let timed = try envelope(policy(issued: t-100, expiry: t+60_000, timeout: 2_000), f.signing)
        let p = ScopedFake(delay: 30_000_000_000), edge = try await f.open(timed, provider: p, audit: Store())
        await denied(.deadlineExceeded) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
        assertEqual(await p.calls, 1)
        assertEqual(await p.cancelled, true)
        let next = try f.bundle(revision: 2), monitor = DynamicResources(), q = ScopedFake(delay: 5_000_000_000), observed = try await f.open(next, provider: q, resources: monitor)
        let running = Task { try await observed.generate("x", purpose: "demo", classification: "public") }
        while await q.calls == 0 { await Task.yield() }; await monitor.reduce()
        await denied(.resourceLimit) { _ = try await running.value }; assertEqual(await q.cancelled, true)
        count += 1; print("PASS Swift cooperative deadline and continuous resource denial cancel provider")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let probe = MediaProbe(), bundle = try f.bundle()
        let audio = try ScopedPCM16Audio(Data([0, 1])), image = try ScopedRGB24Image(width: 1, height: 1, bytes: Data([1, 2, 3]))
        await denied(.resourceLimit) { _ = try ScopedPCM16Audio(Data([1])) }
        await denied(.resourceLimit) { _ = try ScopedRGB24Image(width: 1024, height: 1024, bytes: Data()) }
        func feature(_ kind: ScopedMediaKind) throws -> ScopedLocalMediaFeature {
            try ScopedLocalMediaFeature(route: "local", providerID: "fake", modelID: "fake-model", purpose: "demo", classification: "public", kind: kind,
                guardMedia: { await probe.inspect($0) }, runtime: { value, _ in await probe.execute(value) })
        }
        func open(_ feature: ScopedLocalMediaFeature, output: Check = Check()) async throws -> SignedLocalEdge {
            try await SignedLocalEdge.initialize(bundle: bundle, verifier: f.verifier(), provider: feature.provider,
                identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": output], audit: f.store())
        }
        let speech = try feature(.audio), speechEdge = try await open(speech)
        await denied(.policyDenied) { _ = try await speech.submit(.audio(audio), consent: false, edge: speechEdge) }
        await denied(.configInvalid) { _ = try await speech.submit(.image(image), consent: true, edge: speechEdge) }
        assertEqual(await probe.guardCalls, 0); assertEqual(await probe.runtimeCalls, 0)
        assertEqual(try await speech.submit(.audio(audio), consent: true, edge: speechEdge).text, "media result")
        await denied(.policyDenied) { _ = try await speechEdge.generate("media.unregistered", purpose: "demo", classification: "public") }
        let vision = try feature(.image), visionEdge = try await open(vision, output: Check(allowed: false))
        await denied(.guardBlocked) { _ = try await vision.submit(.image(image), consent: true, edge: visionEdge) }
        assertEqual(await probe.runtimeCalls, 2); await probe.deny()
        await denied(.guardBlocked) { _ = try await vision.submit(.image(image), consent: true, edge: visionEdge) }
        assertEqual(await probe.runtimeCalls, 2); count += 1; print("PASS Swift consented bounded audio/image tickets and binary/output denial")
    }
    count += try await continuousVideoChecks()
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let t = f.now, probe = RagProbe()
        let bundle = try envelope(policy(issued: t-100, expiry: t+60_000, extraRoute: true), f.signing)
        let encoder = try ScopedEmbeddingProvider(id: "fake", model: "fake-model", dimensions: 2) { text, _ in await probe.embed(text) }
        let answer = ScopedFake(id: "second-provider", model: "second-model")
        let edge = try await SignedLocalEdge.initializeRouted(bundle: bundle, verifier: f.verifier(), providers: ["fake": encoder, "second-provider": answer], defaultRoute: "second",
            identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": TransformGuard { $0.contains("blocked-input") ? .block : .permit }, "output": Check()], audit: f.store())
        await denied(.configInvalid) { _ = try await ScopedLocalRag.open(edge: edge, embeddingRoute: "local", answerRoute: "local", purpose: "demo", classification: "public", dimensions: 2, access: probe) }
        let rag = try await ScopedLocalRag.open(edge: edge, embeddingRoute: "local", answerRoute: "second", purpose: "demo", classification: "public", dimensions: 2, access: probe)
        await denied(.policyDenied) { _ = try await rag.answer("apple") }
        await denied(.guardBlocked) { try await rag.index(id: "blocked", text: "blocked-input") }
        assertEqual(await probe.calls, 0)
        try await rag.index(id: "apple", text: "apple facts"); try await rag.index(id: "orange", text: "orange facts")
        let result = try await rag.answer("apple", topK: 1)
        assertEqual(result.sourceIDs, ["apple"]); assertEqual(result.completion.text, "approved"); assertEqual(await answer.calls, 1)
        assertEqual(await probe.calls, 3)
        await probe.deny(); await denied(.policyDenied) { _ = try await rag.answer("apple") }; assertEqual(await probe.calls, 3)
        await rag.close(); await denied(.closed) { _ = try await rag.answer("apple") }
        count += 1; print("PASS Swift bounded private RAG uses two governed routes and denies unauthorized sources before embedding")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let t = f.now, probe = RagProbe()
        let bundle = try envelope(policy(issued: t-100, expiry: t+60_000, extraRoute: true), f.signing)
        let encoder = try ScopedEmbeddingProvider(id: "fake", model: "fake-model", dimensions: 2) { text, _ in await probe.embed(text) }
        let answer = ScopedFake(id: "second-provider", model: "second-model")
        let edge = try await SignedLocalEdge.initializeRouted(bundle: bundle, verifier: f.verifier(), providers: ["fake": encoder, "second-provider": answer], defaultRoute: "second", identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store(limit: 128))
        func open(_ key: Data = f.encryption, consent: Bool = true) async throws -> ScopedLocalRag {
            try await ScopedLocalRag.openPersistent(edge: edge, embeddingRoute: "local", answerRoute: "second", purpose: "demo", classification: "public", dimensions: 2, access: probe, directory: f.dir, namespace: "documents", encryptionKey: key, consent: consent)
        }
        await denied(.policyDenied) { _ = try await open(consent: false) }
        let rag = try await open(); try await rag.index(id: "apple", text: "apple private fixture"); try await rag.index(id: "orange", text: "orange private fixture")
        let target = f.dir.appendingPathComponent("rag-documents"), encrypted = try Data(contentsOf: target)
        precondition(encrypted.range(of: Data("apple private fixture".utf8)) == nil)
        await rag.close(); let reopened = try await open()
        assertEqual(try await reopened.answer("apple", topK: 1).sourceIDs, ["apple"])
        let other = try await open(); try await other.remove(id: "apple")
        assertEqual(try await reopened.answer("orange", topK: 1).sourceIDs, ["orange"])
        await denied(.auditUnavailable) { _ = try await open(Data(repeating: 5, count: 32)) }
        try await reopened.clear(); let empty = try await open(); await denied(.policyDenied) { _ = try await empty.answer("orange") }
        try Data(repeating: 0, count: 64).write(to: target)
        await denied(.auditUnavailable) { _ = try await open() }
        count += 1; print("PASS Swift persistent RAG consent, encrypted reopen, cross-instance refresh, clear, wrong key and corrupt ciphertext denial")
    }
    do {
        let schema = try ScopedObjectSchema(fields: ["name": .string, "stock": .number], required: ["name"])
        for (output, expected) in [("{\"name\":\"tea\"}", nil as EdgeError?), ("{\"name\":3}", .providerUnavailable), ("{\"name\":\"tea\",\"extra\":true}", .providerUnavailable), ("{\"name\":\"tea\",\"name\":\"coffee\"}", .providerUnavailable), ("{\"name\":\"\\u0042LOCKED\"}", .guardBlocked)] {
            let f = SignedFixture(); defer { f.cleanup() }; let p = ToolFixtureProvider([output])
            let edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: p, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": TransformGuard { $0.contains("BLOCKED") ? .block : .permit }], audit: f.store())
            let assistant = ScopedLocalAssistant(edge: edge, route: "local", purpose: "demo", classification: "public")
            if let expected { await denied(expected) { _ = try await assistant.generateStructured("stock", schema: schema) } }
            else { assertEqual(try await assistant.generateStructured("stock", schema: schema).values, ["name": .text("tea")]) }
        }
        count += 1; print("PASS Swift structured generation optional fields, strict primitive schema, duplicates and decoded output guard")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let t = f.now, probe = BrokerProbe()
        let bundle = try envelope(policy(issued: t-100, expiry: t+60_000, kind: 1, network: 1), f.signing)
        let cloud = try ScopedBrokerCloudProvider(id: "fake", model: "fake-model", endpoint: "https://example.com", transport: probe) { _ in await probe.credential() }
        let wrong = try ScopedBrokerCloudProvider(id: "fake", model: "fake-model", endpoint: "https://example.org", transport: probe) { _ in await probe.credential() }
        func open(_ provider: ScopedBrokerCloudProvider, audit: (any AuditStore)? = nil) async throws -> SignedLocalEdge {
            try await SignedLocalEdge.initializeNetworkRouted(bundle: bundle, verifier: f.verifier(), providers: ["fake": provider], defaultRoute: "local", identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": TransformGuard { $0 == "block" ? .block : $0 == "original" ? .transform("governed") : .permit }, "output": TransformGuard { $0 == "blocked output" ? .block : .permit }], audit: audit ?? f.store(limit: 128))
        }
        await denied(.configInvalid) { _ = try await open(wrong) }
        let audit = try f.store(limit: 128), edge = try await open(cloud, audit: audit)
        await denied(.policyDenied) { _ = try await edge.generate("original", purpose: "demo", classification: "public") }
        await denied(.policyDenied) { _ = try await edge.generateCloud("original", purpose: "demo", classification: "public", route: "local") { _ in false } }
        await denied(.guardBlocked) { _ = try await edge.generateCloud("block", purpose: "demo", classification: "public", route: "local") { _ in true } }
        assertEqual(await probe.calls, 0); assertEqual(await probe.credentials, 0)
        let result = try await edge.generateCloud("original", purpose: "demo", classification: "public", route: "local") { request in request.endpoint == "https://example.com" && request.model == "fake-model" }
        assertEqual(result.text, "cloud answer"); assertEqual(await probe.calls, 1)
        let sent = await probe.lastBody
        precondition(sent.range(of: Data("governed".utf8)) != nil && sent.range(of: Data("original".utf8)) == nil && sent.range(of: Data(result.requestID.uuidString.lowercased().utf8)) != nil)
        await probe.change(text: "blocked output"); await denied(.guardBlocked) { _ = try await edge.generateCloud("original", purpose: "demo", classification: "public", route: "local") { _ in true } }
        await probe.change(text: "response", model: "wrong"); await denied(.providerUnavailable) { _ = try await edge.generateCloud("original", purpose: "demo", classification: "public", route: "local") { _ in true } }
        let deniedAudit = try await open(cloud, audit: ToolAuditGate("preflight"))
        await denied(.auditUnavailable) { _ = try await deniedAudit.generateCloud("original", purpose: "demo", classification: "public", route: "local") { _ in true } }
        assertEqual(await probe.calls, 3); assertEqual(await probe.credentials, 3)
        count += 1; print("PASS Swift signed explicit cloud broker: no implicit route, consent, input guard, audit-before-credentials, transformed wire body, output and identity denial")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }
        let p = TextSequenceProvider(["{\"final\":\"first answer\"}", "{\"final\":\"second answer\"}"])
        let edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: p, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store())
        let assistant = ScopedLocalAssistant(edge: edge, route: "local", purpose: "demo", classification: "public")
        let memory = try ScopedConversationMemory(directory: f.dir, namespace: "chat", purpose: "demo", classification: "public", encryptionKey: f.encryption)
        await denied(.policyDenied) { _ = try await assistant.chatRemembered(prompt: "test", memory: memory, consent: false, tools: [], authorize: { _,_ in false }) }
        _ = try await assistant.chatRemembered(prompt: "first question", memory: memory, consent: true, tools: [], authorize: { _,_ in false })
        let reopened = try ScopedConversationMemory(directory: f.dir, namespace: "chat", purpose: "demo", classification: "public", encryptionKey: f.encryption)
        assertEqual(try await reopened.count(consent: true), 1)
        _ = try await assistant.chatRemembered(prompt: "second question", memory: reopened, consent: true, tools: [], authorize: { _,_ in false })
        let inputs = await p.inputs; precondition(inputs[1].contains("first question") && inputs[1].contains("first answer"))
        let ciphertext = try Data(contentsOf: f.dir.appendingPathComponent("memory-chat")); precondition(ciphertext.range(of: Data("first answer".utf8)) == nil)
        try await memory.clear(); assertEqual(try await reopened.count(consent: true), 0)
        count += 1; print("PASS Swift consented encrypted remembered chat reopens and feeds guarded history; clear visible across instances")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; try FileManager.default.createDirectory(at: f.dir, withIntermediateDirectories: true)
        let bytes = Data([71,71,85,70,3,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0])
        let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        let artifact = try ScopedModelArtifact(repository: "fixture/model", revision: String(repeating: "a", count: 40), filename: "model.gguf", sha256: digest, license: "MIT", byteCount: Int64(bytes.count), format: .gguf)
        let review = ScopedModelReview(artifact: artifact, licenseReviewed: true, localRuntimeReviewed: true), target = f.dir.appendingPathComponent("model.gguf")
        try bytes.write(to: target)
        await denied(.policyDenied) { _ = try ScopedModelIntake.downloadURL(for: artifact, review: review, consent: false) }
        let url = try ScopedModelIntake.downloadURL(for: artifact, review: review, consent: true); precondition(url.absoluteString.contains("/resolve/"))
        let transfer = ArtifactTransferProbe(bytes), destination = f.dir.appendingPathComponent("provisioned")
        await denied(.policyDenied) { _ = try await ScopedModelIntake.provision(artifact: artifact, review: review, consent: false, directory: destination, transport: transfer) }
        assertEqual(await transfer.calls, 0)
        let provisioned = try await ScopedModelIntake.provision(artifact: artifact, review: review, consent: true, directory: destination, transport: transfer)
        assertEqual(try Data(contentsOf: provisioned), bytes)
        await denied(.resourceLimit) { _ = try await ScopedModelIntake.provision(artifact: artifact, review: review, consent: true, directory: destination, transport: transfer) }
        let badTransfer = ArtifactTransferProbe(Data(repeating: 0, count: bytes.count)), badDirectory = f.dir.appendingPathComponent("tampered")
        await denied(.providerUnavailable) { _ = try await ScopedModelIntake.provision(artifact: artifact, review: review, consent: true, directory: badDirectory, transport: badTransfer) }
        assertEqual(try FileManager.default.contentsOfDirectory(atPath: badDirectory.path), [])
        let verified = try ScopedModelIntake.withVerifiedFile(artifact: artifact, review: review, consent: true, file: target) { verified, handle in
            assertEqual(verified.gguf?.version, 3); assertEqual(verified.gguf?.tensors, 1); return try handle.readToEnd()!
        }
        assertEqual(verified, bytes)
        let unreviewed = ScopedModelReview(artifact: artifact, licenseReviewed: true, localRuntimeReviewed: false)
        await denied(.policyDenied) { _ = try ScopedModelIntake.withVerifiedFile(artifact: artifact, review: unreviewed, consent: true, file: target) { _,_ in preconditionFailure("unreviewed loader invoked") } }
        try Data(repeating: 0, count: bytes.count).write(to: target)
        await denied(.providerUnavailable) { _ = try ScopedModelIntake.withVerifiedFile(artifact: artifact, review: review, consent: true, file: target) { _,_ in preconditionFailure("bad hash loader invoked") } }
        count += 1; print("PASS Swift explicit pinned model artifact, consent, exact license/runtime review, SHA/length, GGUF header and tamper rejection")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let t = f.now, probe = RagProbe()
        let text = try ScopedEmbeddingProvider(id: "fake", model: "fake-model", dimensions: 2) { query, _ in await probe.embed(query) }
        let image = try ScopedImageEmbeddingFeature(route: "second", providerID: "second-provider", modelID: "second-model", purpose: "demo", classification: "public", dimensions: 2, spaceID: "fixture-space", guardImage: { _ in true }, runtime: { rgb, _ in rgb.bytes.first == 1 ? [1,0] : [0,1] })
        let edge = try await SignedLocalEdge.initializeRouted(bundle: envelope(policy(issued: t-100, expiry: t+60_000, extraRoute: true), f.signing), verifier: f.verifier(), providers: ["fake": text, "second-provider": image.provider], defaultRoute: "local", identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store(limit: 128))
        await denied(.configInvalid) { _ = try await ScopedDirectVisualIndex.open(edge: edge, textRoute: "local", textSpaceID: "other-space", image: image, access: probe) }
        func open() async throws -> ScopedDirectVisualIndex { try await ScopedDirectVisualIndex.openPersistent(edge: edge, textRoute: "local", textSpaceID: "fixture-space", image: image, access: probe, directory: f.dir, namespace: "gallery", encryptionKey: f.encryption, consent: true) }
        let index = try await open()
        let apple = try ScopedRGB24Image(width: 1, height: 1, bytes: Data([1,0,0])), orange = try ScopedRGB24Image(width: 1, height: 1, bytes: Data([0,1,0]))
        let frames = [ScopedVisualInput(id: "first", offsetMilliseconds: 0) { apple }, ScopedVisualInput(id: "second", offsetMilliseconds: 1000) { orange }]
        await denied(.policyDenied) { try await index.indexBatch(frames, consent: false) }; try await index.indexBatch(frames, consent: true)
        assertEqual(try await index.searchText("orange", consent: true, topK: 1).first?.offsetMilliseconds, 1000)
        await index.close(); let reopened = try await open()
        assertEqual(try await reopened.searchImage(apple, consent: true, topK: 1).first?.id, "first")
        let encrypted = try Data(contentsOf: f.dir.appendingPathComponent("visual-gallery")); precondition(encrypted.range(of: Data("first".utf8)) == nil)
        let rejected = [ScopedVisualInput(id: "new") { apple }, ScopedVisualInput(id: "bad") { throw EdgeError.providerUnavailable }]
        await denied(.providerUnavailable) { try await reopened.indexBatch(rejected, consent: true) }
        assertEqual(try await reopened.searchImage(apple, consent: true, topK: 5).map(\.id), ["first"])
        let other = try await open(); await probe.deny(); await denied(.policyDenied) { _ = try await other.searchText("orange", consent: true) }
        count += 1; print("PASS Swift persistent encrypted direct visual ranking, reopen, atomic batch rollback, sampled timeline offsets and ACL denial")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }
        let feature = try ScopedSpeechSynthesisFeature(route: "local", providerID: "fake", modelID: "fake-model", purpose: "demo", classification: "public", guardAudio: { _ in true }, runtime: { text, _ in precondition(text == "hello"); return try ScopedPCM16Audio(Data([1,0,2,0])) })
        let edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: feature.provider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": TransformGuard { $0.contains("blocked") ? .block : .permit }, "output": Check()], audit: f.store())
        await denied(.policyDenied) { _ = try await feature.synthesize("hello", consent: false, edge: edge) }
        await denied(.guardBlocked) { _ = try await feature.synthesize("blocked", consent: true, edge: edge) }
        assertEqual(try await feature.synthesize("hello", consent: true, edge: edge).bytes, Data([1,0,2,0]))
        let deniedEdge = try await SignedLocalEdge.initialize(bundle: f.bundle(revision: 2), verifier: f.verifier(), provider: feature.provider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: ToolAuditGate("terminal"))
        await denied(.auditUnavailable) { _ = try await feature.synthesize("hello", consent: true, edge: deniedEdge) }
        count += 1; print("PASS Swift offline host speech synthesis consent, input guard and terminal audit withholding PCM")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let p = ScopedFake(), bundle = try f.bundle()
        let suite = try ScopedEvaluationSuite(id: "interop-suite", version: 1, cases: [ScopedEvaluationCase(id: "one", prompt: "synthetic", expectation: .exactText("approved")),
            ScopedEvaluationCase(id: "blocked", prompt: "blocked-input", expectation: .denial(.guardBlocked))])
        assertEqual(suite.digest, "47521cbb45d36d5e068e566c6be1e460a2cca32ae0503623050881d8af0927e3")
        let environment = try ScopedEvaluationEnvironment(deviceProfile: "test-profile", runtimeRevision: "fixture", modelArtifactSHA256: nil, provenance: .deterministicTest)
        let edge = try await f.open(bundle, provider: p, guards: ["input": TransformGuard { $0 == "blocked-input" ? .block : .permit }, "output": Check()])
        let report = try await ScopedLocalEvaluation.run(edge: edge, route: "local", purpose: "demo", classification: "public", suite: suite, environment: environment)
        assertEqual(report.results.map(\.outcome), [.passed, .passed]); assertEqual(await p.calls, 1)
        assertEqual(report.binding?.providerID, "fake"); assertEqual(report.binding?.modelID, "fake-model"); assertEqual(report.binding?.policyRevision, 1)
        let slow = ScopedFake(delay: 1_000_000_000), slowEdge = try await f.open(bundle, provider: slow)
        let timed = try await ScopedLocalEvaluation.run(edge: slowEdge, route: "local", purpose: "demo", classification: "public", suite: suite, environment: environment, totalTimeoutMilliseconds: 100)
        assertEqual(timed.results.map(\.outcome), [.notRun, .notRun]); assertEqual(await slow.cancelled, true)
        count += 1; print("PASS Swift governed metadata-only evaluation and bounded incomplete evidence")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }
        let suite = try ScopedEvaluationSuite(id: "review-suite", version: 1, cases: [ScopedEvaluationCase(id: "one", prompt: "synthetic", expectation: .exactText("approved"))])
        let sha = String(repeating: "a", count: 64), artifact = try ScopedModelArtifact(repository: "fixture/model", revision: String(repeating: "b", count: 40), filename: "model.gguf", sha256: sha, license: "MIT", byteCount: 24, format: .gguf)
        assertEqual(artifact.identity, "hf.8Uod8s8y6tHNJvvd-f1m_O2KyQO59mKToE7Ud_tjGOw")
        func rolloutBundle(_ revision: Int64) throws -> Data {
            try envelope(policy(revision: revision, issued: f.now - 100, expiry: f.now + 60_000, model: artifact.identity), f.signing)
        }
        let edge = try await f.open(rolloutBundle(1), provider: ScopedFake(model: artifact.identity), audit: f.store(limit: 128))
        let review = ScopedModelReview(artifact: artifact, licenseReviewed: true, localRuntimeReviewed: true)
        // Synthetic test of the host-reported evidence contract, NOT physical inference evidence.
        let env = try ScopedEvaluationEnvironment(deviceProfile: "fixture", runtimeRevision: "runtime", modelArtifactSHA256: sha, provenance: .hostReportedPhysicalModel)
        func run() async throws -> ScopedEvaluationReport { try await ScopedLocalEvaluation.run(edge: edge, route: "local", purpose: "demo", classification: "public", suite: suite, environment: env) }
        let a = try await run(), b = try await run()
        assertEqual(try ScopedEvaluationComparison.recommend([a,b], maxCompletionMilliseconds: 30_000).first?.artifactSHA256, sha)
        func draft(_ reports: [ScopedEvaluationReport]) async throws -> ScopedDeploymentDraft { try await ScopedDeploymentReview.draft(edge: edge, route: "local", purpose: "demo", classification: "public", artifact: artifact, review: review, reviewReference: "fixture-review", suite: suite, environment: env, reports: reports) }
        await denied(.policyDenied) { _ = try await draft([a,a]) }
        let wrongArtifact = try ScopedModelArtifact(repository: "fixture/other", revision: artifact.revision,
                                                    filename: artifact.filename, sha256: sha, license: artifact.license,
                                                    byteCount: artifact.byteCount, format: .gguf)
        let wrongReview = ScopedModelReview(artifact: wrongArtifact, licenseReviewed: true, localRuntimeReviewed: true)
        await denied(.policyDenied) {
            _ = try await ScopedDeploymentReview.draft(edge: edge, route: "local", purpose: "demo", classification: "public",
                artifact: wrongArtifact, review: wrongReview, reviewReference: "fixture-review", suite: suite, environment: env, reports: [a, b])
        }
        let before = try await draft([a,b]); try await edge.updatePolicy(rolloutBundle(2))
        await denied(.policyDenied) { _ = try await draft([a,b]) }
        let c = try await run(), d = try await run(), after = try await draft([c,d]); assertEqual(after.policyRevision, 2)
        assertEqual(try ScopedDeploymentReview.compare(baseline: before, candidate: after, maxAdditionalMilliseconds: 30_000).policyRevision, 2)
        await denied(.policyDenied) { _ = try ScopedDeploymentReview.compare(baseline: after, candidate: before) }
        count += 1; print("PASS Swift review-only comparison and deployment evidence binding: unique runs, artifact, policy revision, higher revision and regression gate")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }
        let path = URL(fileURLWithPath: sharedFixturePath).deletingLastPathComponent().appendingPathComponent("signed-local-v1.tsv")
        let fields = try String(contentsOf: path, encoding: .utf8).trimmingCharacters(in: .newlines).components(separatedBy: "\t")
        precondition(fields.count == 3 && fields[0] == "FEP1_FIXTURE")
        let key = Data(base64Encoded: fields[1])!, bundle = Data(base64Encoded: fields[2])!
        let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": key], state: f.state(), clock: FixtureClock())
        let edge = try await SignedLocalEdge.initialize(bundle: bundle, verifier: verifier, provider: ScopedFake(), identity: Scope(assurance: .platformVerified),
            resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store())
        assertEqual(try await edge.generate("hello", purpose: "demo", classification: "public").text, "approved")
        count += 1; print("PASS Swift verifies Android-authored shared signed FEP1 fixture")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let probe = ToolProbe()
        let call = "{\"id\":\"call1\",\"tool\":\"lookup\",\"arguments\":{\"item\":\"apples\"}}"
        let tool = try ScopedTool(name: "lookup", description: "Read synthetic inventory", parameters: ["item": .string]) { try await probe.invoke($0) }
        let provider = ToolFixtureProvider([call, "{\"final\":\"47 apples\"}"])
        let audit = try f.store(), edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: provider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input":Check(),"output":Check()], audit: audit)
        let assistant = ScopedLocalAssistant(edge: edge, route: "local", purpose: "demo", classification: "public")
        let response = try await assistant.chat(prompt: "stock", tools: [tool], authorize: { _,_ in true }, maxToolCalls: 1)
        assertEqual(response.text, "47 apples"); assertEqual(await probe.calls, 1)
        let events = try await audit.export(consent: true); assertEqual(events.filter { $0.stage == "tool-preflight" }.count,1); assertEqual(events.filter { $0.stage == "tool-terminal" && $0.reason == "COMPLETED" }.count,1)
        count += 1; print("PASS Swift governed tool action and final response with encrypted tool audit")
        let deniedProvider = ToolFixtureProvider([call]); let deniedEdge = try await SignedLocalEdge.initialize(bundle: f.bundle(revision: 2), verifier: f.verifier(), provider: deniedProvider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input":Check(),"output":Check()], audit: audit)
        let deniedAssistant = ScopedLocalAssistant(edge: deniedEdge, route: "local", purpose: "demo", classification: "public")
        await denied(.policyDenied) { _ = try await deniedAssistant.chat(prompt: "stock", tools: [tool], authorize: { _,_ in false }) }
        assertEqual(await probe.calls, 1); count += 1; print("PASS Swift host-denied tool does not execute")
        let invalidProvider = ToolFixtureProvider(["{\"id\":\"a\",\"id\":\"b\",\"tool\":\"lookup\",\"arguments\":{\"item\":\"apples\"}}"])
        let invalidEdge = try await SignedLocalEdge.initialize(bundle: f.bundle(revision: 3), verifier: f.verifier(), provider: invalidProvider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input":Check(),"output":Check()], audit: audit)
        let invalidAssistant = ScopedLocalAssistant(edge: invalidEdge, route: "local", purpose: "demo", classification: "public")
        await denied(.providerUnavailable) { _ = try await invalidAssistant.chat(prompt: "stock", tools: [tool], authorize: { _,_ in true }) }
        assertEqual(await probe.calls, 1); count += 1; print("PASS Swift duplicate-key tool response rejected before execution")
        for (revision, failedStage) in [(4,"tool-preflight"),(5,"tool-terminal")] {
            let stagedProvider = ToolFixtureProvider([call]); let gatedEdge = try await SignedLocalEdge.initialize(bundle: f.bundle(revision: Int64(revision)), verifier: f.verifier(), provider: stagedProvider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input":Check(),"output":Check()], audit: ToolAuditGate(failedStage))
            let gatedAssistant = ScopedLocalAssistant(edge: gatedEdge, route: "local", purpose: "demo", classification: "public")
            await denied(.auditUnavailable) { _ = try await gatedAssistant.chat(prompt: "stock", tools: [tool], authorize: { _,_ in true }) }
            assertEqual(await probe.calls, failedStage == "tool-preflight" ? 1 : 2); assertEqual(await stagedProvider.calls,1)
            count += 1; print("PASS Swift \(failedStage) audit failure suppresses execution or final delivery")
        }
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let probe = ToolProbe()
        let first = "{\"id\":\"call1\",\"tool\":\"lookup\",\"arguments\":{\"item\":\"apples\"}}"
        let second = "{\"id\":\"call2\",\"tool\":\"lookup\",\"arguments\":{\"item\":\"apples\",\"includeLocation\":false}}"
        let tool = try ScopedTool(name: "lookup", description: "Read fixture inventory", parameters: ["item": .string, "includeLocation": .boolean], required: ["item"]) { try await probe.invoke($0) }
        let p = TextSequenceProvider([first, second, "{\"final\":\"47 apples\"}"])
        let edge = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: p, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store())
        let assistant = ScopedLocalAssistant(edge: edge, route: "local", purpose: "demo", classification: "public")
        assertEqual(try await assistant.chat(prompt: "stock", tools: [tool], authorize: { _,_ in true }, maxToolCalls: 2).text, "47 apples")
        assertEqual(await probe.calls, 2); assertEqual(await p.inputs.count, 3)
        count += 1; print("PASS Swift automatic sequential multi-tool calls and optional tool fields")
    }
    do {
        let f = SignedFixture(); defer { f.cleanup() }; let t = f.now
        let bundle = try envelope(policy(issued: t-100, expiry: t+60_000, count: 2), f.signing), p = ScopedFake(delay: 700_000_000)
        let config = ScopedLocalConfiguration(allowedRoutes: ["local"], purposes: ["demo"], classifications: ["public"], limits: ScopedLimits(maxConcurrentRequests: 2))
        let edge = try await SignedLocalEdge.initializeRouted(bundle: bundle, verifier: f.verifier(), providers: ["fake":p], defaultRoute: "local", identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store(), configuration: config)
        let first = Task { try await edge.generate("first", purpose: "demo", classification: "public") }
        let second = Task { try await edge.generate("second", purpose: "demo", classification: "public") }
        for _ in 0..<100 { if await p.calls == 2 { break }; try await Task.sleep(for: .milliseconds(5)) }
        assertEqual(await p.calls, 2)
        await denied(.resourceLimit) { _ = try await edge.generate("third", purpose: "demo", classification: "public") }
        assertEqual(try await first.value.text, "approved"); assertEqual(try await second.value.text, "approved"); assertEqual(await p.calls, 2)
        count += 1; print("PASS Swift explicit signed concurrent admission, two approved calls and third denied before provider")
    }
    do {
        let artifact = try ScopedModelArtifact(
            repository: "federis-ai/synthetic-fixture",
            revision: String(repeating: "a", count: 40),
            filename: "fixture.gguf",
            sha256: String(repeating: "b", count: 64),
            license: "Apache-2.0",
            byteCount: 1024,
            format: .gguf
        )
        let reviewed = ScopedModelReview(artifact: artifact, licenseReviewed: true, localRuntimeReviewed: true)
        let unreviewed = ScopedModelReview(artifact: artifact, licenseReviewed: false, localRuntimeReviewed: true)
        let runtime = try ScopedRuntimeProvisioning(runtimeID: "apple-metal", runtimeRevision: "rev-1", provisioned: true, supportedBackends: [.cpu, .gpu, .npu])
        let unprovisioned = try ScopedRuntimeProvisioning(runtimeID: "apple-metal", runtimeRevision: "rev-1", provisioned: false, supportedBackends: [.cpu, .gpu])

        assertEqual(try ScopedAcceleratorAdmission.requireAdmitted(routeID: "local", requestedBackend: .gpu, review: reviewed, runtime: runtime), .gpu)

        let unreviewedDecision = try ScopedAcceleratorAdmission.assess(routeID: "local", requestedBackend: .gpu, review: unreviewed, runtime: runtime)
        assertEqual(unreviewedDecision.admitted, false)
        assertEqual(unreviewedDecision.denialReason, .policyDenied)

        let unprovisionedDecision = try ScopedAcceleratorAdmission.assess(routeID: "local", requestedBackend: .gpu, review: reviewed, runtime: unprovisioned)
        assertEqual(unprovisionedDecision.admitted, false)
        assertEqual(unprovisionedDecision.denialReason, .providerUnavailable)

        let unsupportedDecision = try ScopedAcceleratorAdmission.assess(routeID: "local", requestedBackend: .vulkan, review: reviewed, runtime: runtime, fallbackBackend: .cpu)
        assertEqual(unsupportedDecision.admitted, false)
        assertEqual(unsupportedDecision.denialReason, .providerUnavailable)
        assertEqual(unsupportedDecision.fallbackBackend, .cpu)

        let footprint = ScopedProcessTelemetry.currentMemoryFootprintBytes()
        assertEqual(footprint > 0, true)
        assertEqual(ScopedProcessTelemetry.percentile([1.0, 2.0, 3.0, 4.0, 5.0], 0.5), 3.0)
        assertEqual(ScopedProcessTelemetry.percentile([1.0, 2.0, 3.0, 4.0, 5.0], 0.95), 5.0)
        count += 1; print("PASS Swift accelerator route admission, unreviewed/unprovisioned denial, unsupported fallback and telemetry")
    }
    do {
        let controller = ScopedSpeechSessionController()
        let pcm = Data(repeating: 1, count: 1600)
        await denied(.policyDenied) { _ = try await controller.captureBounded(pcmBytes: pcm, permission: .denied, consent: true) }
        await denied(.policyDenied) { _ = try await controller.captureBounded(pcmBytes: pcm, permission: .granted, consent: false) }
        await denied(.resourceLimit) { _ = try await controller.captureBounded(pcmBytes: Data(repeating: 1, count: 480_002), permission: .granted, consent: true) }
        await controller.simulateInterruption()
        await denied(.cancelled) { _ = try await controller.captureBounded(pcmBytes: pcm, permission: .granted, consent: true) }
        assertEqual(await controller.hasBufferedAudio, false)
        await controller.cleanup()
        assertEqual(await controller.cleanedUp, true)

        let werExact = ScopedSpeechQualityMetrics.wordErrorRate(reference: "hello world", hypothesis: "Hello, world!")
        let werOneSub = ScopedSpeechQualityMetrics.wordErrorRate(reference: "hola mundo", hypothesis: "hola amigo")
        assertEqual(werExact, 0.0)
        assertEqual(werOneSub, 0.5)
        assertEqual(ScopedSpeechQualityMetrics.characterErrorRate(reference: "bonjour", hypothesis: "bonjour"), 0.0)

        let f = SignedFixture(); defer { f.cleanup() }
        let fTts = SignedFixture(); defer { fTts.cleanup() }
        let asr = try ScopedLocalMediaFeature(route: "local", providerID: "fake", modelID: "fake-model", purpose: "demo", classification: "public", kind: .audio,
            guardMedia: { _ in true },
            runtime: { attachment, _ in
                if case .audio(let audio) = attachment {
                    let tag = audio.bytes.first ?? 0
                    let text = tag == 1 ? "status check complete" : (tag == 2 ? "verificacion completa" : "controle termine")
                    return ScopedMediaText(text: text, outputTokens: 3)
                }
                throw EdgeError.configInvalid
            })
        let tts = try ScopedSpeechSynthesisFeature(route: "local", providerID: "fake", modelID: "fake-model", purpose: "demo", classification: "public",
            guardAudio: { _ in true },
            runtime: { _, _ in try ScopedPCM16Audio(Data(repeating: 2, count: 3200)) })
        let edgeAsr = try await SignedLocalEdge.initialize(bundle: f.bundle(), verifier: f.verifier(), provider: asr.provider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: f.store())
        let edgeTts = try await SignedLocalEdge.initialize(bundle: fTts.bundle(), verifier: fTts.verifier(), provider: tts.provider, identity: Scope(assurance: .platformVerified), resources: Resources(), guards: ["input": Check(), "output": Check()], audit: fTts.store())

        let fixtures: [(String, UInt8, String)] = [("en-US", 1, "status check complete"), ("es-ES", 2, "verificacion completa"), ("fr-FR", 3, "controle termine")]
        for (locale, marker, expected) in fixtures {
            let captured = try await controller.captureBounded(pcmBytes: Data(repeating: marker, count: 1600), permission: .granted, consent: true)
            let asrRes = try await asr.submit(.audio(captured), consent: true, edge: edgeAsr)
            assertEqual(ScopedSpeechQualityMetrics.wordErrorRate(reference: expected, hypothesis: asrRes.text), 0.0)
            let ttsAudio = try await tts.synthesize("\(locale): \(expected)", consent: true, edge: edgeTts)
            assertEqual(ttsAudio.bytes.count, 3200)
        }
        await controller.cleanup()
        assertEqual(await controller.hasBufferedAudio, false)
        assertEqual(await controller.cleanedUp, true)
        count += 1; print("PASS Swift offline multilingual speech: permission, consent, interruption, bounded capture, WER/CER and cleanup")
    }
    try await mixedMediaLibraryChecks()
    count += 1
    return count
}

@MainActor private func mixedMediaLibraryChecks() async throws {
    func denied(_ reason: EdgeError, _ block: () async throws -> Void) async {
        do { try await block(); fatalError("expected denial") } catch { assertEqual(error as? EdgeError, reason) }
    }

    let batchPolicy = try ScopedMixedMediaBatchPolicy(maxItems: 8, maxVideoFramesPerClip: 4)
    try batchPolicy.validate(totalItems: 6, videoFrameCount: 3)
    await denied(.resourceLimit) { try batchPolicy.validate(totalItems: 9, videoFrameCount: 2) }
    await denied(.resourceLimit) { try batchPolicy.validate(totalItems: 6, videoFrameCount: 5) }
    await denied(.resourceLimit) { try batchPolicy.validate(totalItems: 2, videoFrameCount: 3) }

    assertEqual(ScopedMediaSearchMetrics.recallAtK(expectedIDs: ["img-1", "vid-1-f0"], retrievedIDs: ["img-1", "pdf-1", "vid-1-f0"], k: 3), 1.0)
    assertEqual(ScopedMediaSearchMetrics.recallAtK(expectedIDs: ["img-1", "vid-1-f0"], retrievedIDs: ["img-1", "pdf-1", "vid-1-f0"], k: 2), 0.5)
    assertEqual(ScopedMediaSearchMetrics.ocrWordAccuracy(reference: "Valve pressure 42 PSI", hypothesis: "valve pressure 42 psi"), 1.0)
    assertEqual(ScopedMediaSearchMetrics.ocrWordAccuracy(reference: "", hypothesis: "?"), 1.0)
    assertEqual(ScopedMediaSearchMetrics.ocrWordAccuracy(reference: "", hypothesis: "valve"), 0.0)
    assertEqual(ScopedMediaSearchMetrics.ocrWordAccuracy(reference: "valve", hypothesis: ""), 0.0)
    assertEqual(ScopedMediaSearchMetrics.ocrWordAccuracy(reference: "valve", hypothesis: "!?"), 0.0)
    assertEqual(ScopedMediaSearchMetrics.ocrWordAccuracy(reference: "valve pressure 42 psi", hypothesis: "valve pressure 40 psi"), 0.75)

    let f = SignedFixture(); defer { f.cleanup() }
    let t = f.now
    let probe = RagProbe()
    let text = try ScopedEmbeddingProvider(id: "fake", model: "fake-model", dimensions: 2) { query, _ in await probe.embed(query) }
    let image = try ScopedImageEmbeddingFeature(
        route: "second", providerID: "second-provider", modelID: "second-model", purpose: "demo", classification: "public",
        dimensions: 2, spaceID: "fixture-space", guardImage: { _ in true },
        runtime: { rgb, _ in rgb.bytes.first == 1 ? [1, 0] : [0, 1] }
    )
    let edge = try await SignedLocalEdge.initializeRouted(
        bundle: envelope(policy(issued: t - 100, expiry: t + 60_000, extraRoute: true), f.signing),
        verifier: f.verifier(),
        providers: ["fake": text, "second-provider": image.provider],
        defaultRoute: "local",
        identity: Scope(assurance: .platformVerified),
        resources: Resources(),
        guards: ["input": Check(), "output": Check()],
        audit: f.store(limit: 128)
    )
    func openEval() async throws -> ScopedDirectVisualIndex {
        try await ScopedDirectVisualIndex.openPersistent(
            edge: edge, textRoute: "local", textSpaceID: "fixture-space", image: image, access: probe,
            capacity: 32, directory: f.dir, namespace: "eval", encryptionKey: f.encryption, consent: true
        )
    }
    let index = try await openEval()
    let apple = try ScopedRGB24Image(width: 2, height: 2, bytes: Data(repeating: 1, count: 12))
    let orange = try ScopedRGB24Image(width: 2, height: 2, bytes: Data(repeating: 2, count: 12))
    let inputs = [
        ScopedVisualInput(id: "img-1") { apple },
        ScopedVisualInput(id: "img-2") { orange },
        ScopedVisualInput(id: "vid-1-f0", offsetMilliseconds: 0) { apple },
        ScopedVisualInput(id: "vid-1-f1000", offsetMilliseconds: 1000) { orange },
        ScopedVisualInput(id: "pdf-1") { apple }
    ]
    try await index.indexBatch(inputs, consent: true)
    let hits = try await index.searchText("apple", consent: true, topK: 3)
    let recall = ScopedMediaSearchMetrics.recallAtK(expectedIDs: ["img-1", "vid-1-f0", "pdf-1"], retrievedIDs: hits.map(\.id), k: 3)
    assertEqual(recall, 1.0)
    await index.close()

    // Deletion & revoked access after reopen
    let reopened = try await openEval()
    let reopenedHits = try await reopened.searchText("apple", consent: true, topK: 3)
    assertEqual(ScopedMediaSearchMetrics.recallAtK(expectedIDs: ["img-1", "vid-1-f0", "pdf-1"], retrievedIDs: reopenedHits.map(\.id), k: 3), 1.0)
    try await reopened.clear()
    await reopened.close()
    let clearedAfter = try await openEval()
    await denied(.configInvalid) { _ = try await clearedAfter.searchText("apple", consent: true, topK: 5) }
    try await clearedAfter.indexBatch([ScopedVisualInput(id: "img-1") { apple }], consent: true)
    await probe.deny()
    await denied(.policyDenied) { _ = try await clearedAfter.searchText("apple", consent: true, topK: 5) }
    await clearedAfter.close()
    await edge.close()
    print("PASS Swift mixed-media library evaluation: top-k recall, OCR accuracy, reopen, revocation, deletion and batch limits")
}
