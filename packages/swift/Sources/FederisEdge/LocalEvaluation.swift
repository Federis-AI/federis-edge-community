import Foundation
import CryptoKit

public enum ScopedEvaluationExpectation: Sendable { case exactText(String), denial(EdgeError) }
public struct ScopedEvaluationCase: Sendable {
    public let id: String, prompt: String, expectation: ScopedEvaluationExpectation
    public init(id: String, prompt: String, expectation: ScopedEvaluationExpectation) { self.id = id; self.prompt = prompt; self.expectation = expectation }
}
/// Public synthetic data only: hashes are not anonymization.
public struct ScopedEvaluationSuite: Sendable {
    public let id: String, version: Int, digest: String, cases: [ScopedEvaluationCase]
    public init(id: String, version: Int, cases: [ScopedEvaluationCase]) throws {
        guard edgeID(id), (1...Int(Int32.max)).contains(version), (1...32).contains(cases.count), Set(cases.map(\.id)).count == cases.count,
              cases.allSatisfy({ edgeID($0.id) && $0.prompt.utf8.count <= 16_384 }), cases.contains(where: { if case .exactText = $0.expectation { return true }; return false }) else { throw EdgeError.configInvalid }
        var encoded = Data(); encoded.evaluationInt(0x46454531); encoded.evaluationID(id); encoded.evaluationInt(version); encoded.evaluationInt(cases.count)
        for item in cases {
            encoded.evaluationID(item.id); encoded.evaluationText(item.prompt)
            switch item.expectation {
            case .exactText(let value): guard value.utf8.count <= 32_768 else { throw EdgeError.configInvalid }; encoded.append(0); encoded.evaluationText(value)
            case .denial(let reason): encoded.append(1); encoded.evaluationID(reason.wireReason)
            }
        }
        self.id = id; self.version = version; self.cases = cases; digest = SHA256.hash(data: encoded).map { String(format: "%02x", $0) }.joined()
    }
}
public enum ScopedEvaluationProvenance: String, Sendable { case deterministicTest, hostReportedPhysicalModel }
public struct ScopedEvaluationEnvironment: Sendable, Equatable {
    public let deviceProfile: String, runtimeRevision: String, modelArtifactSHA256: String?, provenance: ScopedEvaluationProvenance
    public init(deviceProfile: String, runtimeRevision: String, modelArtifactSHA256: String?, provenance: ScopedEvaluationProvenance) throws {
        guard edgeID(deviceProfile), edgeID(runtimeRevision), modelArtifactSHA256.map({ $0.range(of: "^[0-9a-f]{64}$", options: .regularExpression) == $0.startIndex..<$0.endIndex }) != false,
              provenance != .hostReportedPhysicalModel || modelArtifactSHA256 != nil else { throw EdgeError.configInvalid }
        self.deviceProfile = deviceProfile; self.runtimeRevision = runtimeRevision; self.modelArtifactSHA256 = modelArtifactSHA256; self.provenance = provenance
    }
}
public enum ScopedEvaluationOutcome: Sendable, Equatable { case passed, failed, notRun }
public struct ScopedEvaluationResult: Sendable {
    public let id: String, outcome: ScopedEvaluationOutcome, elapsedMilliseconds: Int?, denial: EdgeError?
}
public struct ScopedEvaluationBinding: Sendable, Equatable {
    public let providerID: String, modelID: String, policyRevision: Int, policySHA256: String
}
public struct ScopedEvaluationReport: Sendable {
    public let runID: UUID
    public let suiteDigest: String, suiteID: String, suiteVersion: Int, route: String, purpose: String, classification: String
    public let environment: ScopedEvaluationEnvironment, results: [ScopedEvaluationResult]
    public let binding: ScopedEvaluationBinding?
}
public enum ScopedLocalEvaluation {
    private enum Step: Sendable { case approved(String), denied(EdgeError), notRun }
    /// Measures governed wall-clock completion, not raw model throughput. Reports never contain prompts or outputs.
    public static func run(edge: SignedLocalEdge, route: String, purpose: String, classification: String, suite: ScopedEvaluationSuite,
                           environment: ScopedEvaluationEnvironment, totalTimeoutMilliseconds: Int = 120_000) async throws -> ScopedEvaluationReport {
        guard [route, purpose, classification].allSatisfy(edgeID), (1...300_000).contains(totalTimeoutMilliseconds) else { throw EdgeError.configInvalid }
        let initial = try? await edge.evaluationBinding(route: route, purpose: purpose, classification: classification)
        var results: [ScopedEvaluationResult] = []; let deadline = ContinuousClock.now.advanced(by: .milliseconds(totalTimeoutMilliseconds))
        for item in suite.cases {
            guard !Task.isCancelled else { throw EdgeError.cancelled }
            if ContinuousClock.now >= deadline { break }
            let started = ContinuousClock.now
            let step = await withTaskGroup(of: Step.self) { group in
                group.addTask {
                    do { return .approved(try await edge.generate(item.prompt, purpose: purpose, classification: classification, route: route).text) }
                    catch { return .denied(error as? EdgeError ?? .providerUnavailable) }
                }
                group.addTask { try? await ContinuousClock().sleep(until: deadline); return .notRun }
                let next = await group.next() ?? .notRun; group.cancelAll(); return next
            }
            guard !Task.isCancelled else { throw EdgeError.cancelled }
            let duration = started.duration(to: .now).components
            let elapsed = max(0, Int(duration.seconds * 1000 + duration.attoseconds / 1_000_000_000_000_000))
            switch step {
            case .notRun: break
            case .approved(let text):
                let pass: Bool; if case .exactText(let expected) = item.expectation { pass = text.utf8.elementsEqual(expected.utf8) } else { pass = false }
                results.append(ScopedEvaluationResult(id: item.id, outcome: pass ? .passed : .failed, elapsedMilliseconds: elapsed, denial: nil))
            case .denied(let reason):
                let pass: Bool; if case .denial(let expected) = item.expectation { pass = reason == expected } else { pass = false }
                results.append(ScopedEvaluationResult(id: item.id, outcome: pass ? .passed : .failed, elapsedMilliseconds: elapsed, denial: reason))
            }
            if case .notRun = step { break }
        }
        results += suite.cases.dropFirst(results.count).map { ScopedEvaluationResult(id: $0.id, outcome: .notRun, elapsedMilliseconds: nil, denial: nil) }
        let ending = try? await edge.evaluationBinding(route: route, purpose: purpose, classification: classification)
        guard !Task.isCancelled else { throw EdgeError.cancelled }
        return ScopedEvaluationReport(runID: UUID(), suiteDigest: suite.digest, suiteID: suite.id, suiteVersion: suite.version, route: route, purpose: purpose, classification: classification, environment: environment, results: results,
            binding: initial == ending ? initial : nil)
    }
}

private extension EdgeError {
    var wireReason: String {
        var result = ""; for character in rawValue { if character.isUppercase { result += "_" }; result += character.uppercased() }; return result
    }
}
private extension Data {
    mutating func evaluationInt(_ value: Int) { var x = UInt32(value).bigEndian; Swift.withUnsafeBytes(of: &x) { append(contentsOf: $0) } }
    mutating func evaluationID(_ value: String) { var n = UInt16(value.utf8.count).bigEndian; Swift.withUnsafeBytes(of: &n) { append(contentsOf: $0) }; append(contentsOf: value.utf8) }
    mutating func evaluationText(_ value: String) { evaluationInt(value.utf8.count); append(contentsOf: value.utf8) }
}
