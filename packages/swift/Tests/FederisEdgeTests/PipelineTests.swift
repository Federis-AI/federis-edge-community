import Foundation
import FederisEdge

struct Verifier: PolicyVerifier {
    var expired = false
    var invalid = false
    var limits = Limits()
    func verify(_ bundle: Data) async throws -> Policy {
        if invalid { throw EdgeError.policyInvalid }
        return Policy(version: 1, expiresAt: Date().addingTimeInterval(expired ? -1 : 60), provider: "fake", model: "fake-model", purposes: ["demo"], classifications: ["public"], limits: limits)
    }
}
struct Identity: IdentityResolver { var trusted = true; func isTrusted() async throws -> Bool { trusted } }
struct Check: Guard {
    var allowed = true; var crash = false
    func allows(_ text: String) async throws -> Bool { if crash { throw EdgeError.guardUnavailable }; return allowed }
}
actor Provider: LocalProvider {
    nonisolated let id = "fake", model = "fake-model"
    var calls = 0
    let delay: UInt64
    let holdFirst: Bool
    private var firstContinuation: CheckedContinuation<Void, Never>?
    init(delay: UInt64 = 0, holdFirst: Bool = false) {
        self.delay = delay
        self.holdFirst = holdFirst
    }
    func generate(_ input: String, limits: Limits) async throws -> String {
        calls += 1
        if holdFirst && calls == 1 {
            await withCheckedContinuation { firstContinuation = $0 }
        }
        if delay > 0 { try await Task.sleep(nanoseconds: delay) }
        return "approved"
    }
    func releaseFirst() {
        firstContinuation?.resume()
        firstContinuation = nil
    }
    func isFirstHeld() -> Bool { firstContinuation != nil }
}
actor Store: AuditStore {
    var events: [AuditEvent] = []
    let failAt: Int?
    init(failAt: Int? = nil) { self.failAt = failAt }
    func append(_ event: AuditEvent) throws {
        if events.count == failAt { throw EdgeError.auditUnavailable }
        events.append(event)
    }
}
@MainActor final class PipelineTests {
    func sdk(_ provider: Provider, _ store: Store = Store(), input: Check = Check(), output: Check = Check(), identity: Identity = Identity(), verifier: Verifier = Verifier()) async throws -> FederisEdge {
        try await FederisEdge.initialize(bundle: Data(), verifier: verifier, provider: provider, identity: identity, inputGuard: input, outputGuard: output, audit: store)
    }
    func denied(_ expected: EdgeError, file: StaticString = #fileID, line: UInt = #line, _ operation: () async throws -> Void) async {
        do { try await operation(); fatalError("Expected denial: \(expected)", file: file, line: line) } catch { assertEqual(error as? EdgeError, expected) }
    }
    func testApprovedAndMetadataAudit() async throws {
        let p = Provider(), a = Store(), edge = try await sdk(p, a)
        let result = try await edge.generate("sensitive prompt", purpose: "demo", classification: "public")
        assertEqual(result.text, "approved")
        let events = await a.events
        assertEqual(events.map(\.stage), ["preflight", "terminal"])
        assertEqual(events.map(\.reason), ["allowed", "allowed"])
        precondition(events.allSatisfy { $0.requestID == result.requestID && $0.policyVersion == 1 })
    }
    func testPurposeDeniedBeforeProvider() async throws {
        let p = Provider(), edge = try await sdk(p)
        await denied(.policyDenied) { _ = try await edge.generate("x", purpose: "unknown", classification: "public") }
        let calls = await p.calls; assertEqual(calls, 0)
    }
    func testInputBlockedAndGuardFailure() async throws {
        for guardrail in [Check(allowed: false), Check(crash: true)] {
            let p = Provider(), edge = try await sdk(p, input: guardrail)
            await denied(guardrail.crash ? .guardUnavailable : .guardBlocked) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
            let calls = await p.calls; assertEqual(calls, 0)
        }
    }
    func testOutputDeniedNeverReturnsResult() async throws {
        let p = Provider(), edge = try await sdk(p, output: Check(allowed: false))
        await denied(.guardBlocked) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
        let calls = await p.calls; assertEqual(calls, 1)
    }
    func testAuditFailures() async throws {
        for stage in [0, 1] {
            let p = Provider(), edge = try await sdk(p, Store(failAt: stage))
            await denied(.auditUnavailable) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
            let calls = await p.calls; assertEqual(calls, stage)
        }
    }
    func testInvalidExpiredPolicy() async {
        await denied(.policyInvalid) { _ = try await self.sdk(Provider(), verifier: Verifier(invalid: true)) }
        await denied(.policyExpired) { _ = try await self.sdk(Provider(), verifier: Verifier(expired: true)) }
    }
    func testIdentityAndInputBounds() async throws {
        let p = Provider(), edge = try await sdk(p, identity: Identity(trusted: false))
        await denied(.identityUntrusted) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
        let bounded = try await sdk(p, verifier: Verifier(limits: Limits(inputBytes: 1)))
        await denied(.resourceLimit) { _ = try await bounded.generate("é", purpose: "demo", classification: "public") }
        let calls = await p.calls; assertEqual(calls, 0)
    }
    func testDeadlineSuppressesLateOutput() async throws {
        let edge = try await sdk(Provider(delay: 20_000_000), verifier: Verifier(limits: Limits(timeoutMilliseconds: 1)))
        await denied(.deadlineExceeded) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
    }
    func testOutputBounds() async throws {
        let edge = try await sdk(Provider(), verifier: Verifier(limits: Limits(outputBytes: 1)))
        await denied(.resourceLimit) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
    }
    func testInvalidLimits() async {
        await denied(.configInvalid) { _ = try await self.sdk(Provider(), verifier: Verifier(limits: Limits(inputBytes: 0))) }
    }
    func testConcurrentRequestRejectedAndSlotReleased() async throws {
        let p = Provider(holdFirst: true), edge = try await sdk(p)
        let first = Task { try await edge.generate("x", purpose: "demo", classification: "public") }
        while !(await p.isFirstHeld()) { await Task.yield() }
        await denied(.resourceLimit) { _ = try await edge.generate("x", purpose: "demo", classification: "public") }
        await p.releaseFirst()
        _ = try await first.value
        _ = try await edge.generate("x", purpose: "demo", classification: "public")
        let calls = await p.calls; assertEqual(calls, 2)
    }
    func sharedFixtures(_ path: String) async throws {
        let rows = try String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").dropFirst()
        for row in rows {
            let cells = row.components(separatedBy: "\t")
            precondition(cells.count == 10)
            let provider = Provider()
            let edge = try await sdk(provider, input: Check(allowed: cells[4] == "true"), output: Check(allowed: cells[5] == "true"),
                verifier: Verifier(limits: Limits(inputBytes: Int(cells[6])!, outputBytes: Int(cells[7])!)))
            let expected: [String: EdgeError] = ["POLICY_DENIED": .policyDenied, "GUARD_BLOCKED": .guardBlocked, "RESOURCE_LIMIT": .resourceLimit]
            do {
                _ = try await edge.generate(cells[1], purpose: cells[2], classification: cells[3])
                precondition(cells[8] == "ALLOWED", "Unexpected delivery in \(cells[0])")
            } catch {
                assertEqual(error as? EdgeError, expected[cells[8]])
            }
            let calls = await provider.calls
            assertEqual(calls, Int(cells[9])!)
        }
        print("PASS: \(rows.count) shared governance fixtures")
    }
    func testCancellation() async throws {
        let p = Provider(delay: 50_000_000), edge = try await sdk(p)
        let task = Task { try await edge.generate("x", purpose: "demo", classification: "public") }
        task.cancel()
        await denied(.cancelled) { _ = try await task.value }
        let calls = await p.calls; assertEqual(calls, 0)
    }
}

func assertEqual<T: Equatable>(_ lhs: T, _ rhs: T) { precondition(lhs == rhs, "Assertion failed: \(lhs) != \(rhs)") }
public enum TestRunner {
    public static func emitAuditFixture() async throws { try await emitSwiftAuditFixture() }
    @MainActor public static func runGovernance() async throws {
        let tests = PipelineTests()
        try await tests.testApprovedAndMetadataAudit()
        try await tests.testPurposeDeniedBeforeProvider()
        try await tests.testInputBlockedAndGuardFailure()
        try await tests.testOutputDeniedNeverReturnsResult()
        try await tests.testAuditFailures()
        await tests.testInvalidExpiredPolicy()
        try await tests.testIdentityAndInputBounds()
        try await tests.testDeadlineSuppressesLateOutput()
        try await tests.testCancellation()
        try await tests.testOutputBounds()
        await tests.testInvalidLimits()
        try await tests.testConcurrentRequestRejectedAndSlotReleased()
        print("PASS: 12 governance checks")
    }
    @MainActor public static func runSigned(fixturePath: String) async throws {
        print("PASS: \(try await signedLocalChecks(sharedFixturePath: fixturePath)) additional signed Swift governance cases")
    }
    @MainActor public static func runShared(fixturePath: String) async throws {
        try await PipelineTests().sharedFixtures(fixturePath)
    }
}
