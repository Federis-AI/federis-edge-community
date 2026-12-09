import Foundation
import FederisEdge
import CryptoKit

// Development fakes only. Replace verifier and storage before production use.
struct DemoVerifier: PolicyVerifier {
    func verify(_ bundle: Data) async throws -> Policy {
        Policy(version: 1, expiresAt: Date().addingTimeInterval(60), provider: "demo", model: "fake", purposes: ["demo"], classifications: ["public"])
    }
}
struct DemoIdentity: IdentityResolver { func isTrusted() async throws -> Bool { true } }
struct DemoGuard: Guard { func allows(_ text: String) async throws -> Bool { !text.contains("blocked") } }
struct DemoProvider: LocalProvider {
    let id = "demo", model = "fake"
    func generate(_ input: String, limits: Limits) async throws -> String { "Federis Edge approved this fake completion." }
}
actor DemoAudit: AuditStore {
    func append(_ event: AuditEvent) { print("Audit: \(event.stage) / \(event.reason) / policy \(event.policyVersion)") }
}
struct FixtureClock: SwiftPolicyClock {
    func wallMillis() -> Int64 { 1_700_000_001_000 }
    func monotonicMillis() -> Int64 { 1000 }
}
struct ScopedDemoIdentity: ScopedIdentityResolver {
    func resolve(purpose: String, classification: String) async throws -> ScopedContext {
        ScopedContext(assurance: .platformVerified, purposes: ["demo"], classifications: ["public"])
    }
}
struct ScopedDemoResources: ScopedResourceProbe { func current() async throws -> ScopedResources { ScopedResources(availableMemory: 1000, batteryPercent: 100) } }
struct ScopedDemoProvider: ScopedLocalProvider {
    let id = "fake", model = "fake-model"
    func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
        let text: String
        if input.hasPrefix("Return ONLY a JSON object") { text = "{\"name\":\"tea\",\"stock\":47}" }
        else if input.hasPrefix("Return ONLY JSON:") { text = input.contains("TOOL_DATA:") ? "{\"final\":\"47 items in stock\"}" : "{\"id\":\"call1\",\"tool\":\"lookup_inventory\",\"arguments\":{\"item\":\"tea\"}}" }
        else { text = "Deterministic signed demo result" }
        return ScopedResponse(text: text, outputTokens: 1, provider: id, model: model)
    }
}

if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--signed-fixture" {
    // The fixed historical clock and key are test-fixture-only, not production identity or time.
    let fields = try String(contentsOfFile: CommandLine.arguments[2], encoding: .utf8).trimmingCharacters(in: .newlines).components(separatedBy: "\t")
    guard fields.count == 3, fields[0] == "FEP1_FIXTURE", let key = Data(base64Encoded: fields[1]), let bundle = Data(base64Encoded: fields[2]) else { throw EdgeError.policyInvalid }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("federis-demo-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let encryption = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    let state = try EncryptedPolicyWatermarkStore(directory: directory, namespace: "demo", encryptionKey: encryption)
    let audit = try EncryptedLocalAuditStore(directory: directory, namespace: "demo", encryptionKey: encryption)
    let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": key], state: state, clock: FixtureClock())
    let edge = try await SignedLocalEdge.initialize(bundle: bundle, verifier: verifier, provider: ScopedDemoProvider(), identity: ScopedDemoIdentity(),
        resources: ScopedDemoResources(), guards: ["input": DemoGuard(), "output": DemoGuard()], audit: audit)
    _ = try await edge.generate("Hello", purpose: "demo", classification: "public")
    print("PASS: Android-authored signed policy fixture; deterministic provider; \(try await audit.export(consent: true).count) encrypted audit events")
    let signing = P256.Signing.PrivateKey(), challenge = Data((0..<32).map(UInt8.init)) // test key/challenge only
    let signed = try await edge.exportSignedAudit(consent: true, scope: "demo", challenge: challenge, pinnedPublicKey: signing.publicKey.derRepresentation) {
        try signing.signature(for: $0).derRepresentation
    }
    let snapshot = try SwiftAuditSnapshot.verify(signed, expectedScope: "demo", expectedChallenge: challenge, pinnedPublicKey: signing.publicKey.derRepresentation)
    print("PASS: independently verified \(snapshot.events.count) signed audit events")
    let suite = try ScopedEvaluationSuite(id: "demo", version: 1, cases: [ScopedEvaluationCase(id: "result", prompt: "public test", expectation: .exactText("Deterministic signed demo result"))])
    let environment = try ScopedEvaluationEnvironment(deviceProfile: "demo-device", runtimeRevision: "fake", modelArtifactSHA256: nil, provenance: .deterministicTest)
    let report = try await ScopedLocalEvaluation.run(edge: edge, route: "local", purpose: "demo", classification: "public", suite: suite, environment: environment)
    guard report.results.allSatisfy({ $0.outcome == .passed }) else { throw EdgeError.providerUnavailable }
    print("PASS: governed synthetic evaluation (no real model)")
    let assistant = ScopedLocalAssistant(edge: edge, route: "local", purpose: "demo", classification: "public")
    let schema = try ScopedObjectSchema(fields: ["name": .string, "stock": .number])
    let structured = try await assistant.generateStructured("Inventory example", schema: schema)
    guard structured.values["stock"] == .number(47) else { throw EdgeError.providerUnavailable }
    let lookup = try ScopedTool(name: "lookup_inventory", description: "Read synthetic stock", parameters: ["item": .string]) { call in
        guard call.arguments["item"] == .text("tea") else { throw EdgeError.policyDenied }; return "47"
    }
    let answer = try await assistant.chat(prompt: "How much tea is in stock?", tools: [lookup], authorize: { call,_ in call.name == "lookup_inventory" })
    guard answer.text == "47 items in stock" else { throw EdgeError.providerUnavailable }
    print("PASS: typed generation and host-authorized tool dialogue (deterministic provider)")
    await edge.close()
} else {
    let sdk = try await FederisEdge.initialize(bundle: Data(), verifier: DemoVerifier(), provider: DemoProvider(), identity: DemoIdentity(), inputGuard: DemoGuard(), outputGuard: DemoGuard(), audit: DemoAudit())
    let result = try await sdk.generate("Hello", purpose: "demo", classification: "public")
    print(result.text)
    do { _ = try await sdk.generate("blocked", purpose: "demo", classification: "public") }
    catch { print("Denied: \(error)") }
}
