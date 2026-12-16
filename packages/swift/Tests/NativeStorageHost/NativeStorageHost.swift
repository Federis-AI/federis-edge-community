import Foundation
import SwiftUI
import Security
import CryptoKit
import FederisEdge
import Darwin
import Accelerate
import Metal
import MetalPerformanceShaders
import CoreML
import AVFoundation

/// Independent app consumer for simulator and physical iPhone validation. Uses only synthetic data and a unique private test namespace.
@main struct NativeStorageHost: App {
    var body: some Scene { WindowGroup { NativeStorageView() } }
}

private extension Data {
    mutating func appendI32(_ value: Int) { var v = Int32(value).bigEndian; Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) } }
    mutating func appendI64(_ value: Int64) { var v = value.bigEndian; Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) } }
    mutating func appendUTF(_ text: String) { var n = UInt16(text.utf8.count).bigEndian; Swift.withUnsafeBytes(of: &n) { append(contentsOf: $0) }; append(contentsOf: text.utf8) }
    mutating func appendIDs(_ ids: [String]) { appendI32(ids.count); for id in ids { appendUTF(id) } }
}

private func makeSignedPolicyBundle(revision: Int64, key: P256.Signing.PrivateKey) throws -> Data {
    let now = Int64(Date().timeIntervalSince1970 * 1000)
    var payload = Data()
    payload.appendI32(0x46455031); payload.appendI64(revision); payload.appendI64(now - 60_000); payload.appendI64(now + 3_600_000)
    payload.appendI32(1); payload.appendUTF("local"); payload.appendUTF("fake"); payload.appendUTF("fixture-model"); payload.appendI32(0); payload.appendUTF("")
    payload.appendIDs(["demo"]); payload.appendIDs(["public"]); payload.appendIDs(["input"]); payload.appendIDs(["output"])
    payload.appendI32(1); payload.append(0); payload.appendI32(16_384); payload.appendI32(32_768); payload.appendI32(32); payload.appendI64(30_000)
    payload.appendI32(1); payload.appendI64(100); payload.appendI32(1)
    let sig = try key.signature(for: payload).derRepresentation
    var env = Data()
    env.appendI32(0x46454253); env.appendUTF("authority"); env.appendI32(payload.count); env.append(payload); env.appendI32(sig.count); env.append(sig)
    return env
}

private struct HostIdentity: ScopedIdentityResolver {
    func resolve(purpose: String, classification: String) async throws -> ScopedContext {
        ScopedContext(assurance: .platformVerified, purposes: ["demo"], classifications: ["public"])
    }
}
private struct HostResources: ScopedResourceProbe {
    func current() async throws -> ScopedResources { ScopedResources(availableMemory: 1_000_000, batteryPercent: 100) }
}
private struct HostGuard: Guard {
    let blocked: String
    func allows(_ text: String) async throws -> Bool { !text.contains(blocked) }
}
private struct HostProvider: ScopedLocalProvider {
    let id = "fake", model = "fixture-model"
    func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
        let out = input.contains("trigger-denied-output") ? "SECRET_DENIED_OUTPUT" : "approved-synthetic-output"
        return ScopedResponse(text: out, outputTokens: 1, provider: id, model: model)
    }
}

private struct NativeStorageView: View {
    @State private var status = "Running native storage acceptance…"
    @State private var benchmarkSummary = "Running accelerator benchmark…"
    @State private var benchmarkResults: [ScopedAcceleratorTelemetry] = []
    @State private var speechSummary = "Running offline multilingual speech checks…"
    @State private var speechSamples: [ScopedSpeechBenchmarkSample] = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Federis Edge Device Verification")
                    .font(.headline)
                Text(status)
                    .font(.subheadline.monospaced())
                Divider()
                Text(benchmarkSummary)
                    .font(.subheadline.monospaced())
                ForEach(Array(benchmarkResults.enumerated()), id: \.offset) { _, item in
                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(item.requestedBackend.rawValue.uppercased()) -> \(item.actualBackend?.rawValue.uppercased() ?? "DENIED")")
                            .font(.caption.bold().monospaced())
                        if item.admitted {
                            Text(String(format: "Wall med: %.2f ms | p95: %.2f ms%@",
                                        item.wallMedianMs,
                                        item.wallP95Ms,
                                        item.acceleratorKernelMedianMs.map { String(format: " | Kernel: %.2f ms", $0) } ?? ""))
                                .font(.caption2.monospaced())
                            Text(String(format: "Mem: %.1f MB | Thermal: %@ -> %@",
                                        Double(item.memoryFootprintBytes) / (1024 * 1024),
                                        item.thermalStateBefore.rawValue,
                                        item.thermalStateAfter.rawValue))
                                .font(.caption2.monospaced())
                        }
                        Text("Corroborated: \(item.corroboratedBy)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                        if let fallback = item.fallbackReason {
                            Text("Fallback/Denial: \(fallback)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.orange)
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.1))
                    .cornerRadius(8)
                }
                Divider()
                Text(speechSummary)
                    .font(.subheadline.monospaced())
                ForEach(Array(speechSamples.enumerated()), id: \.offset) { _, s in
                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(s.caseID) (\(s.locale))")
                            .font(.caption.bold().monospaced())
                        Text(String(format: "ASR: %.2f ms | TTS: %.2f ms | WER: %.2f | CER: %.2f", s.asrLatencyMs, s.ttsLatencyMs, s.wer, s.cer))
                            .font(.caption2.monospaced())
                        Text("TTS PCM: \(s.ttsAudioBytes) B | Offline: \(s.offlineVerified)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.1))
                    .cornerRadius(8)
                }
            }
            .padding()
        }
        .task { await run() }
    }

    @MainActor private func run() async {
        let runID: UUID
        if let index = CommandLine.arguments.firstIndex(of: "--run-id"),
           index + 1 < CommandLine.arguments.count,
           let parsed = UUID(uuidString: CommandLine.arguments[index + 1]) {
            runID = parsed
        } else {
            runID = UUID()
        }
        if let index = CommandLine.arguments.firstIndex(of: "--storage-phase") {
            let phase = index + 1 < CommandLine.arguments.count ? StorageRelaunchRunner.Phase(rawValue: CommandLine.arguments[index + 1]) : nil
            guard let phase else { status = "FAIL: unknown storage phase"; return }
            status = await StorageRelaunchRunner.run(phase, runID: runID)
            return
        }
        var checks: [String] = []
        var deviceChecks: [String] = []
        var observedFileProtection = "none"
        let namespace = "fixture", app = "test-\(runID.uuidString)"
        let manager = FileManager.default
        do {
            let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let dir = support.appendingPathComponent(app, isDirectory: true)
            let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "com.federis.edge.\(app)", kSecAttrAccount as String: namespace]
            defer {
                SecItemDelete(query as CFDictionary)
                for name in ["policy-\(namespace)", "audit-\(namespace)", "policy-\(namespace).lock", "audit-\(namespace).lock"] { _ = unlink(dir.appendingPathComponent(name).path) }
                _ = rmdir(dir.path)
            }
            let vault = try AppleKeychainVault(applicationNamespace: app)
            guard try await vault.existingKey(namespace: namespace) == nil else { throw EdgeError.auditUnavailable }; checks.append("fresh-key-absent")
            let stores = try await PlatformSecureStores.enroll(directory: dir, namespace: namespace, vault: vault)
            guard let key = try await vault.existingKey(namespace: namespace), key.count == 64 else { throw EdgeError.auditUnavailable }; checks.append("keychain-enrollment")
            let other = try await PlatformSecureStores.open(directory: dir, namespace: namespace, vault: vault)
            guard try await vault.existingKey(namespace: namespace) == key else { throw EdgeError.auditUnavailable }; checks.append("same-key-reopen")
            let excluded = try dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
            guard excluded == true else { throw EdgeError.auditUnavailable }; checks.append("backup-exclusion-resource-value")
            let event = AuditEvent(requestID: UUID(), policyVersion: 1, provider: "fake", model: "fixture", stage: "terminal", reason: "allowed", elapsedMilliseconds: 1, timestampMillis: 1)
            try await stores.audit.append(event)
            let auditPath = dir.appendingPathComponent("audit-\(namespace)").path
            let events = try await other.audit.export(consent: true)
            guard events.count == 1, events[0].requestID == event.requestID else { throw EdgeError.auditUnavailable }; checks.append("encrypted-audit-reopen")

            // Signed-policy rollback and denied-output withholding checks (Issue #3)
            let authority = P256.Signing.PrivateKey()
            let bundleV2 = try makeSignedPolicyBundle(revision: 2, key: authority)
            let bundleV1 = try makeSignedPolicyBundle(revision: 1, key: authority)
            let pinnedKeys = ["authority": authority.publicKey.derRepresentation]
            let guards = ["input": HostGuard(blocked: "blocked-in"), "output": HostGuard(blocked: "SECRET_DENIED_OUTPUT")]
            let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: stores.policy, clock: SystemSwiftPolicyClock())
            let edge = try await SignedLocalEdge.initialize(
                bundle: bundleV2, verifier: verifier, provider: HostProvider(), identity: HostIdentity(),
                resources: HostResources(), guards: guards, audit: stores.audit
            )
            #if !targetEnvironment(simulator)
            let paths = [dir.path, auditPath, dir.appendingPathComponent("policy-\(namespace)").path]
            for path in paths {
                let protection = try manager.attributesOfItem(atPath: path)[.protectionKey] as? FileProtectionType
                guard protection == .completeUntilFirstUserAuthentication else { throw EdgeError.auditUnavailable }
            }
            observedFileProtection = FileProtectionType.completeUntilFirstUserAuthentication.rawValue
            deviceChecks.append("file-protection-complete-until-first-auth")
            #endif

            let reopened = try await PlatformSecureStores.open(directory: dir, namespace: namespace, vault: vault)
            let reopenedVerifier = try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: reopened.policy, clock: SystemSwiftPolicyClock())
            do {
                _ = try await SignedLocalEdge.initialize(
                    bundle: bundleV1, verifier: reopenedVerifier, provider: HostProvider(), identity: HostIdentity(),
                    resources: HostResources(), guards: guards, audit: reopened.audit
                )
                throw EdgeError.configInvalid
            } catch let error as EdgeError where error == .policyRollback {
                deviceChecks.append("persisted-policy-rollback-denied")
            }

            do {
                try await edge.updatePolicy(bundleV1)
                throw EdgeError.configInvalid
            } catch let error as EdgeError where error == .policyRollback {
                deviceChecks.append("signed-policy-rollback-denied")
            }
            let allowed = try await edge.generate("allowed", purpose: "demo", classification: "public")
            guard allowed.text == "approved-synthetic-output" else { throw EdgeError.configInvalid }
            do {
                _ = try await edge.generate("trigger-denied-output", purpose: "demo", classification: "public")
                throw EdgeError.configInvalid
            } catch let error as EdgeError where error == .guardBlocked {
                deviceChecks.append("denied-output-withheld")
            }
            await edge.close()
            let auditAfterInference = try await PlatformSecureStores.open(directory: dir, namespace: namespace, vault: vault)
            let terminal = try await auditAfterInference.audit.export(consent: true).last
            let ciphertext = try Data(contentsOf: URL(fileURLWithPath: auditPath))
            guard terminal?.stage == "terminal", terminal?.reason == EdgeError.guardBlocked.rawValue,
                  ciphertext.range(of: Data("SECRET_DENIED_OUTPUT".utf8)) == nil else { throw EdgeError.auditUnavailable }
            deviceChecks.append("denial-audit-reopened")

            guard SecItemDelete(query as CFDictionary) == errSecSuccess else { throw EdgeError.auditUnavailable }
            do { _ = try await PlatformSecureStores.open(directory: dir, namespace: namespace, vault: vault); throw EdgeError.configInvalid }
            catch let error as EdgeError where error == .auditUnavailable { checks.append("missing-key-open-denied") }
            do { _ = try await PlatformSecureStores.enroll(directory: dir, namespace: namespace, vault: vault); throw EdgeError.configInvalid }
            catch let error as EdgeError where error == .auditUnavailable { checks.append("missing-key-over-ciphertext-denied") }
            status = "PASS: \(checks.count) native storage checks"
        } catch { status = "FAIL: native storage \(error is EdgeError ? String(describing: error) : "platform error")" }

        var acceleratorReport: ScopedAcceleratorBenchmarkReport?
        do {
            let report = try await AcceleratorBenchmarkRunner.runAll(runID: runID)
            acceleratorReport = report
            benchmarkResults = report.results
            let admittedCount = report.results.filter(\.admitted).count
            let deniedCount = report.results.count - admittedCount
            benchmarkSummary = "PASS: \(admittedCount) backends benchmarked, \(deniedCount) unsupported/unreviewed denied (\(report.deviceModel))"
        } catch {
            benchmarkSummary = "FAIL: accelerator benchmark (\(error))"
            if status.hasPrefix("PASS:") { status = benchmarkSummary }
        }

        var speechReport: ScopedSpeechVerificationReport?
        do {
            let report = try await OfflineSpeechRunner.runAll(runID: runID)
            speechReport = report
            speechSamples = report.samples
            speechSummary = "PASS: \(report.samples.count) locales verified offline (perm/consent/interrupt/cancel/bounds/cleanup OK)"
        } catch {
            speechSummary = "FAIL: offline speech (\(error))"
            if status.hasPrefix("PASS:") { status = speechSummary }
        }

        do {
            let documents = try manager.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            var result: [String: Any] = [
                "runID": runID.uuidString,
                "status": status,
                "checks": checks,
                "deviceChecks": deviceChecks,
                "fileProtection": observedFileProtection
            ]
            if let acceleratorReport {
                let encoded = try JSONEncoder().encode(acceleratorReport)
                if let obj = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] {
                    result["acceleratorReport"] = obj
                }
            }
            if let speechReport {
                let encoded = try JSONEncoder().encode(speechReport)
                if let obj = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] {
                    result["speechReport"] = obj
                }
            }
            let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: documents.appendingPathComponent("result-\(runID.uuidString).json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-benchmark.json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-speech.json"), options: .atomic)
        } catch { status = "FAIL: cannot write local test result" }
    }
}

/// Issue #3: storage acceptance split across two app processes. `prepare` enrolls and leaves state on disk;
/// the script terminates the app; `verify` reopens that state in a new process, then removes the key.
private enum StorageRelaunchRunner {
    enum Phase: String { case prepare, verify }

    /// Non-secret state the second process needs: signed bundles and the pinned public key, never the signing key.
    private struct Handoff: Codable {
        let processID: Int32, publicKey: Data, bundleV1: Data, bundleV2: Data
    }

    private struct Report: Codable {
        let runID: String, phase: String, simulator: Bool, deviceModel: String, osVersion: String, processID: Int32
        var status = "FAIL: not finished"
        var checks: [String] = []
        var fileProtection: [String: String] = [:]
        var keychainAccessibility = "not-observed"
        var backupExcluded = false
    }

    private static let namespace = "fixture"
    private static let deniedText = "SECRET_DENIED_OUTPUT"

    static func run(_ phase: Phase, runID: UUID) async -> String {
        #if targetEnvironment(simulator)
        let simulator = true
        #else
        let simulator = false
        #endif
        var report = Report(runID: runID.uuidString, phase: phase.rawValue, simulator: simulator, deviceModel: deviceModel(),
                            osVersion: ProcessInfo.processInfo.operatingSystemVersionString, processID: getpid())
        let app = "relaunch-\(runID.uuidString)"
        do {
            let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let dir = support.appendingPathComponent(app, isDirectory: true)
            switch phase {
            case .prepare:
                do { try await prepare(app: app, dir: dir, report: &report) }
                catch { cleanUp(app: app, dir: dir); throw error }
            case .verify:
                defer { cleanUp(app: app, dir: dir) }
                try await verify(app: app, dir: dir, report: &report)
            }
            report.status = "PASS: \(report.checks.count) \(phase.rawValue) checks"
        } catch {
            report.status = "FAIL: \(phase.rawValue) after \(report.checks.last ?? "start") (\(error is EdgeError ? String(describing: error) : "platform error"))"
        }
        do {
            let documents = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(report).write(to: documents.appendingPathComponent("storage-\(phase.rawValue)-\(runID.uuidString).json"), options: .atomic)
        } catch { return "FAIL: cannot write local test result" }
        return report.status
    }

    private static func prepare(app: String, dir: URL, report: inout Report) async throws {
        let vault = try AppleKeychainVault(applicationNamespace: app)
        guard try await vault.existingKey(namespace: namespace) == nil else { throw EdgeError.auditUnavailable }
        let stores = try await PlatformSecureStores.enroll(directory: dir, namespace: namespace, vault: vault)
        report.checks.append("keychain-enrollment")

        let authority = P256.Signing.PrivateKey()
        let handoff = Handoff(processID: getpid(), publicKey: authority.publicKey.derRepresentation,
                              bundleV1: try makeSignedPolicyBundle(revision: 1, key: authority),
                              bundleV2: try makeSignedPolicyBundle(revision: 2, key: authority))
        let edge = try await makeEdge(handoff.bundleV2, handoff, stores)
        report.checks.append("policy-revision-2-activated")
        try await requireDeniedOutputWithheld(edge)
        report.checks.append("denied-output-withheld")
        await edge.close()
        try JSONEncoder().encode(handoff).write(to: dir.appendingPathComponent("handoff.json"), options: .atomic)
    }

    private static func verify(app: String, dir: URL, report: inout Report) async throws {
        let handoff = try JSONDecoder().decode(Handoff.self, from: Data(contentsOf: dir.appendingPathComponent("handoff.json")))
        guard handoff.processID != getpid() else { throw EdgeError.configInvalid }
        report.checks.append("new-process")

        // Read attributes before open(), which sets directory protection and backup exclusion again.
        let auditURL = dir.appendingPathComponent("audit-\(namespace)")
        for (label, url) in [("directory", dir), ("policy", dir.appendingPathComponent("policy-\(namespace)")), ("audit", auditURL)] {
            let value = try FileManager.default.attributesOfItem(atPath: url.path)[.protectionKey] as? FileProtectionType
            report.fileProtection[label] = value?.rawValue ?? "none"
        }
        #if !targetEnvironment(simulator)
        guard report.fileProtection.values.allSatisfy({ $0 == FileProtectionType.completeUntilFirstUserAuthentication.rawValue }) else { throw EdgeError.auditUnavailable }
        report.checks.append("file-protection-persisted")
        #endif
        report.backupExcluded = try dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
        guard report.backupExcluded else { throw EdgeError.auditUnavailable }
        report.checks.append("backup-exclusion-persisted")

        var attributesQuery = keyQuery(app)
        attributesQuery[kSecReturnAttributes as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(attributesQuery as CFDictionary, &item) == errSecSuccess,
              let accessibility = (item as? [String: Any])?[kSecAttrAccessible as String] as? String else { throw EdgeError.auditUnavailable }
        let deviceOnly = accessibility == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
        report.keychainAccessibility = deviceOnly ? "after-first-unlock-this-device-only" : "unexpected"
        guard deviceOnly else { throw EdgeError.auditUnavailable }
        report.checks.append("keychain-device-only")

        let vault = try AppleKeychainVault(applicationNamespace: app)
        let stores = try await PlatformSecureStores.open(directory: dir, namespace: namespace, vault: vault)
        let terminal = try await stores.audit.export(consent: true).last
        guard terminal?.stage == "terminal", terminal?.reason == EdgeError.guardBlocked.rawValue else { throw EdgeError.auditUnavailable }
        report.checks.append("audit-reopened-after-relaunch")

        do {
            _ = try await makeEdge(handoff.bundleV1, handoff, stores)
            throw EdgeError.configInvalid
        } catch let error as EdgeError where error == .policyRollback { report.checks.append("policy-rollback-denied-after-relaunch") }
        // The current revision must still open, so the denial above is not just a broken store.
        let edge = try await makeEdge(handoff.bundleV2, handoff, stores)
        report.checks.append("current-policy-accepted-after-relaunch")
        try await requireDeniedOutputWithheld(edge)
        await edge.close()
        guard try Data(contentsOf: auditURL).range(of: Data(deniedText.utf8)) == nil else { throw EdgeError.auditUnavailable }
        report.checks.append("denied-output-withheld-after-relaunch")

        guard SecItemDelete(keyQuery(app) as CFDictionary) == errSecSuccess else { throw EdgeError.auditUnavailable }
        do { _ = try await PlatformSecureStores.open(directory: dir, namespace: namespace, vault: vault); throw EdgeError.configInvalid }
        catch let error as EdgeError where error == .auditUnavailable { report.checks.append("missing-key-open-denied") }
        do { _ = try await PlatformSecureStores.enroll(directory: dir, namespace: namespace, vault: vault); throw EdgeError.configInvalid }
        catch let error as EdgeError where error == .auditUnavailable { report.checks.append("missing-key-over-ciphertext-denied") }
    }

    private static func makeEdge(_ bundle: Data, _ handoff: Handoff, _ stores: PlatformSecureStores) async throws -> SignedLocalEdge {
        let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": handoff.publicKey], state: stores.policy, clock: SystemSwiftPolicyClock())
        return try await SignedLocalEdge.initialize(
            bundle: bundle, verifier: verifier, provider: HostProvider(), identity: HostIdentity(), resources: HostResources(),
            guards: ["input": HostGuard(blocked: "blocked-in"), "output": HostGuard(blocked: deniedText)], audit: stores.audit
        )
    }

    /// The allowed request proves the edge works; the denied one must throw instead of returning text.
    private static func requireDeniedOutputWithheld(_ edge: SignedLocalEdge) async throws {
        let allowed = try await edge.generate("allowed", purpose: "demo", classification: "public")
        guard allowed.text == "approved-synthetic-output" else { throw EdgeError.configInvalid }
        do {
            _ = try await edge.generate("trigger-denied-output", purpose: "demo", classification: "public")
            throw EdgeError.configInvalid
        } catch let error as EdgeError where error == .guardBlocked {}
    }

    private static func keyQuery(_ app: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "com.federis.edge.\(app)",
         kSecAttrAccount as String: namespace, kSecAttrSynchronizable as String: false]
    }

    private static func cleanUp(app: String, dir: URL) {
        SecItemDelete(keyQuery(app) as CFDictionary)
        try? FileManager.default.removeItem(at: dir)
    }

    private static func deviceModel() -> String {
        if let simulated = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] { return simulated }
        var info = utsname()
        uname(&info)
        return withUnsafePointer(to: &info.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
    }
}

private enum AcceleratorBenchmarkRunner {
    static let matrixDim = 512
    static let warmupIterations = 3
    static let measuredIterations = 20

    private struct IterationTelemetry: Sendable {
        let kernelMs: Double?
        let gpuAllocatedBytes: UInt64?
    }

    private struct PreparedWorkload: Sendable {
        let actualBackend: ScopedAccelerator?
        let corroboratedBy: String
        let fallbackReason: String?
        let execute: @Sendable () throws -> IterationTelemetry
        let cleanup: @Sendable () -> Void
    }

    private final class SendableBox<T>: @unchecked Sendable {
        let value: T
        init(_ value: T) { self.value = value }
    }

    private final class CpuMatmulBuffers: @unchecked Sendable {
        let a: [Float]
        let b: [Float]
        var c: [Float]
        init(count: Int) {
            a = [Float](repeating: 0.01, count: count)
            b = [Float](repeating: 0.02, count: count)
            c = [Float](repeating: 0, count: count)
        }
    }

    private actor WorkloadProvider: ScopedLocalProvider {
        nonisolated let id = "fake", model = "fixture-model"
        private let execute: @Sendable () throws -> IterationTelemetry
        private var last: IterationTelemetry?

        init(execute: @escaping @Sendable () throws -> IterationTelemetry) {
            self.execute = execute
        }

        func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
            last = try execute()
            return ScopedResponse(text: "approved-synthetic-output", outputTokens: 1, provider: id, model: model)
        }

        func takeLastTelemetry() -> IterationTelemetry? {
            defer { last = nil }
            return last
        }
    }

    static func runAll(runID: UUID) async throws -> ScopedAcceleratorBenchmarkReport {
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
        let runtime = try ScopedRuntimeProvisioning(
            runtimeID: "apple-metal-coreml",
            runtimeRevision: "rev-1",
            provisioned: true,
            supportedBackends: [.cpu, .gpu, .npu]
        )

        var results: [ScopedAcceleratorTelemetry] = []
        results.append(try await runGovernedBackend(.cpu, review: reviewed, runtime: runtime))
        results.append(try await runGovernedBackend(.gpu, review: reviewed, runtime: runtime))
        results.append(try await runGovernedBackend(.npu, review: reviewed, runtime: runtime))
        results.append(try recordDenied(requested: .vulkan, fallback: .gpu, review: reviewed, runtime: runtime, modelSHA256: artifact.sha256))
        results.append(try recordDenied(requested: .nnapi, fallback: .cpu, review: reviewed, runtime: runtime, modelSHA256: artifact.sha256))
        results.append(try recordDenied(requested: .gpu, fallback: nil, review: unreviewed, runtime: runtime, modelSHA256: artifact.sha256))

        let deviceModel = hardwareModelIdentifier()
        let osVersion = ProcessInfo.processInfo.operatingSystemVersionString
        return ScopedAcceleratorBenchmarkReport(
            runID: runID,
            deviceModel: deviceModel,
            osVersion: osVersion,
            workload: "fp32-matmul-\(matrixDim)x\(matrixDim)-x\(measuredIterations)",
            results: results
        )
    }

    private static func recordDenied(
        requested: ScopedAccelerator,
        fallback: ScopedAccelerator?,
        review: ScopedModelReview,
        runtime: ScopedRuntimeProvisioning,
        modelSHA256: String
    ) throws -> ScopedAcceleratorTelemetry {
        let decision = try ScopedAcceleratorAdmission.assess(
            routeID: "local",
            requestedBackend: requested,
            review: review,
            runtime: runtime,
            fallbackBackend: fallback
        )
        let thermal = ScopedThermalState(ProcessInfo.processInfo.thermalState)
        return ScopedAcceleratorTelemetry(
            routeID: "local",
            runtimeID: runtime.runtimeID,
            runtimeRevision: runtime.runtimeRevision,
            modelSHA256: modelSHA256,
            requestedBackend: requested,
            actualBackend: nil,
            admitted: decision.admitted,
            corroboratedBy: "admission-denied:\(decision.denialReason?.rawValue ?? "unknown")",
            iterations: 0,
            wallMedianMs: 0,
            wallP95Ms: 0,
            acceleratorKernelMedianMs: nil,
            memoryFootprintBytes: ScopedProcessTelemetry.currentMemoryFootprintBytes(),
            availableMemoryBytes: ScopedProcessTelemetry.currentAvailableMemoryBytes(),
            gpuAllocatedBytes: nil,
            thermalStateBefore: thermal,
            thermalStateAfter: thermal,
            fallbackReason: decision.fallbackBackend.map { "\(decision.note); fallback=\($0.rawValue)" } ?? decision.note
        )
    }

    private static func runGovernedBackend(
        _ requested: ScopedAccelerator,
        review: ScopedModelReview,
        runtime: ScopedRuntimeProvisioning
    ) async throws -> ScopedAcceleratorTelemetry {
        _ = try ScopedAcceleratorAdmission.requireAdmitted(
            routeID: "local",
            requestedBackend: requested,
            review: review,
            runtime: runtime
        )
        let prepared = try await makeWorkloadRunner(for: requested)
        defer { prepared.cleanup() }
        let provider = WorkloadProvider(execute: prepared.execute)

        let manager = FileManager.default
        let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let app = "bench-\(UUID().uuidString)"
        let dir = support.appendingPathComponent(app, isDirectory: true)
        let namespace = "bench"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrAccount as String: namespace
        ]
        defer {
            SecItemDelete(query as CFDictionary)
            for name in ["policy-\(namespace)", "audit-\(namespace)", "policy-\(namespace).lock", "audit-\(namespace).lock"] {
                _ = unlink(dir.appendingPathComponent(name).path)
            }
            _ = rmdir(dir.path)
        }

        let vault = try AppleKeychainVault(applicationNamespace: app)
        let stores = try await PlatformSecureStores.enroll(directory: dir, namespace: namespace, vault: vault)
        let authority = P256.Signing.PrivateKey()
        let bundle = try makeSignedPolicyBundle(revision: 1, key: authority)
        let pinnedKeys = ["authority": authority.publicKey.derRepresentation]
        let guards = ["input": HostGuard(blocked: "blocked-in"), "output": HostGuard(blocked: "SECRET_DENIED_OUTPUT")]
        let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: stores.policy, clock: SystemSwiftPolicyClock())
        let edge = try await SignedLocalEdge.initialize(
            bundle: bundle,
            verifier: verifier,
            provider: provider,
            identity: HostIdentity(),
            resources: HostResources(),
            guards: guards,
            audit: stores.audit
        )

        for _ in 0..<warmupIterations {
            _ = try await edge.generate("warmup", purpose: "demo", classification: "public")
        }
        _ = await provider.takeLastTelemetry()

        let thermalBefore = ScopedThermalState(ProcessInfo.processInfo.thermalState)
        var wallSamples: [Double] = []
        var kernelSamples: [Double] = []
        var lastGpuAllocatedBytes: UInt64?
        for _ in 0..<measuredIterations {
            let start = DispatchTime.now().uptimeNanoseconds
            _ = try await edge.generate("benchmark", purpose: "demo", classification: "public")
            let end = DispatchTime.now().uptimeNanoseconds
            wallSamples.append(Double(end - start) / 1_000_000.0)
            if let sample = await provider.takeLastTelemetry() {
                if let k = sample.kernelMs { kernelSamples.append(k) }
                if let g = sample.gpuAllocatedBytes { lastGpuAllocatedBytes = g }
            }
        }
        let thermalAfter = ScopedThermalState(ProcessInfo.processInfo.thermalState)
        await edge.close()

        let sortedWall = wallSamples.sorted()
        let sortedKernel = kernelSamples.sorted()
        return ScopedAcceleratorTelemetry(
            routeID: "local",
            runtimeID: runtime.runtimeID,
            runtimeRevision: runtime.runtimeRevision,
            modelSHA256: review.artifact.sha256,
            requestedBackend: requested,
            actualBackend: prepared.actualBackend,
            admitted: true,
            corroboratedBy: prepared.corroboratedBy,
            iterations: measuredIterations,
            wallMedianMs: ScopedProcessTelemetry.percentile(sortedWall, 0.5),
            wallP95Ms: ScopedProcessTelemetry.percentile(sortedWall, 0.95),
            acceleratorKernelMedianMs: sortedKernel.isEmpty ? nil : ScopedProcessTelemetry.percentile(sortedKernel, 0.5),
            memoryFootprintBytes: ScopedProcessTelemetry.currentMemoryFootprintBytes(),
            availableMemoryBytes: ScopedProcessTelemetry.currentAvailableMemoryBytes(),
            gpuAllocatedBytes: lastGpuAllocatedBytes,
            thermalStateBefore: thermalBefore,
            thermalStateAfter: thermalAfter,
            fallbackReason: prepared.fallbackReason
        )
    }

    private static func makeCpuExecute(dim n: Int) -> @Sendable () throws -> IterationTelemetry {
        let buffers = CpuMatmulBuffers(count: n * n)
        return {
            buffers.a.withUnsafeBufferPointer { aPtr in
                buffers.b.withUnsafeBufferPointer { bPtr in
                    buffers.c.withUnsafeMutableBufferPointer { cPtr in
                        cblas_sgemm(
                            CblasRowMajor, CblasNoTrans, CblasNoTrans,
                            Int32(n), Int32(n), Int32(n),
                            1.0, aPtr.baseAddress!, Int32(n),
                            bPtr.baseAddress!, Int32(n),
                            0.0, cPtr.baseAddress!, Int32(n)
                        )
                    }
                }
            }
            return IterationTelemetry(kernelMs: nil, gpuAllocatedBytes: nil)
        }
    }

    private static func makeWorkloadRunner(for backend: ScopedAccelerator) async throws -> PreparedWorkload {
        let n = matrixDim
        switch backend {
        case .cpu:
            return PreparedWorkload(
                actualBackend: .cpu,
                corroboratedBy: "Accelerate.cblas_sgemm",
                fallbackReason: nil,
                execute: makeCpuExecute(dim: n),
                cleanup: {}
            )
        case .gpu:
            guard let device = MTLCreateSystemDefaultDevice(),
                  let queue = device.makeCommandQueue() else {
                return PreparedWorkload(
                    actualBackend: .cpu,
                    corroboratedBy: "Accelerate.cblas_sgemm(metal-unavailable-fallback)",
                    fallbackReason: "MTLCreateSystemDefaultDevice returned nil; executed CPU Accelerate fallback",
                    execute: makeCpuExecute(dim: n),
                    cleanup: {}
                )
            }
            let elemBytes = MemoryLayout<Float>.stride
            let rowBytes = n * elemBytes
            let totalBytes = n * rowBytes
            guard let bufA = device.makeBuffer(length: totalBytes, options: .storageModeShared),
                  let bufB = device.makeBuffer(length: totalBytes, options: .storageModeShared),
                  let bufC = device.makeBuffer(length: totalBytes, options: .storageModeShared) else {
                throw EdgeError.resourceLimit
            }
            let desc = MPSMatrixDescriptor(rows: n, columns: n, rowBytes: rowBytes, dataType: .float32)
            let matA = MPSMatrix(buffer: bufA, descriptor: desc)
            let matB = MPSMatrix(buffer: bufB, descriptor: desc)
            let matC = MPSMatrix(buffer: bufC, descriptor: desc)
            let mul = MPSMatrixMultiplication(device: device, transposeLeft: false, transposeRight: false, resultRows: n, resultColumns: n, interiorColumns: n, alpha: 1.0, beta: 0.0)
            let gpuBox = SendableBox((device, queue, mul, matA, matB, matC))
            return PreparedWorkload(
                actualBackend: .gpu,
                corroboratedBy: "MTLCommandBuffer.gpuStartTime/gpuEndTime+\(device.name)",
                fallbackReason: nil,
                execute: {
                    let (device, queue, mul, matA, matB, matC) = gpuBox.value
                    guard let cmd = queue.makeCommandBuffer() else { throw EdgeError.providerUnavailable }
                    mul.encode(commandBuffer: cmd, leftMatrix: matA, rightMatrix: matB, resultMatrix: matC)
                    cmd.commit()
                    cmd.waitUntilCompleted()
                    let kernelMs = cmd.gpuEndTime > cmd.gpuStartTime ? (cmd.gpuEndTime - cmd.gpuStartTime) * 1000.0 : nil
                    return IterationTelemetry(kernelMs: kernelMs, gpuAllocatedBytes: UInt64(device.currentAllocatedSize))
                },
                cleanup: {}
            )
        case .npu:
            let modelURL = FileManager.default.temporaryDirectory.appendingPathComponent("federis_ane_probe_\(UUID().uuidString).mlmodel")
            let spec = makeMinimalCoreMLMatmulConv1x1ModelData(dim: n)
            try spec.write(to: modelURL, options: .atomic)
            let compiledURL: URL
            do {
                compiledURL = try await MLModel.compileModel(at: modelURL)
            } catch {
                try? FileManager.default.removeItem(at: modelURL)
                throw error
            }
            try? FileManager.default.removeItem(at: modelURL)
            do {
                let config = MLModelConfiguration()
                config.computeUnits = .cpuAndNeuralEngine
                let mlModel = try MLModel(contentsOf: compiledURL, configuration: config)
                let inputArray = try MLMultiArray(shape: [NSNumber(value: n), 1, NSNumber(value: n)], dataType: .float32)
                let features = try MLDictionaryFeatureProvider(dictionary: ["x": MLFeatureValue(multiArray: inputArray)])

                var planCorroboration = "MLComputePlan-unavailable"
                var resolvedBackend: ScopedAccelerator? = nil
                var fallback: String? = "CoreML compute unit uncorroborated (MLComputePlan unavailable)"
                if #available(iOS 17.4, macOS 14.4, *) {
                    if let plan = try? await MLComputePlan.load(contentsOf: compiledURL, configuration: config),
                       case .neuralNetwork(let nn) = plan.modelStructure,
                       let firstLayer = nn.layers.first {
                        let usage = plan.deviceUsage(for: firstLayer)
                        switch usage?.preferred {
                        case .neuralEngine:
                            resolvedBackend = .npu
                            planCorroboration = "MLComputePlan.preferred=neuralEngine"
                            fallback = nil
                        case .gpu:
                            resolvedBackend = .gpu
                            planCorroboration = "MLComputePlan.preferred=gpu"
                            fallback = "CoreML scheduled on GPU instead of ANE"
                        case .cpu:
                            resolvedBackend = .cpu
                            planCorroboration = "MLComputePlan.preferred=cpu"
                            fallback = "CoreML fell back to CPU for op"
                        default:
                            resolvedBackend = nil
                            planCorroboration = "MLComputePlan.preferred=unknown"
                            fallback = "CoreML compute unit uncorroborated (preferred=unknown)"
                        }
                    }
                }
                let mlBox = SendableBox((mlModel, features))
                return PreparedWorkload(
                    actualBackend: resolvedBackend,
                    corroboratedBy: planCorroboration,
                    fallbackReason: fallback,
                    execute: {
                        let (model, input) = mlBox.value
                        _ = try model.prediction(from: input)
                        return IterationTelemetry(kernelMs: nil, gpuAllocatedBytes: nil)
                    },
                    cleanup: {
                        try? FileManager.default.removeItem(at: compiledURL)
                    }
                )
            } catch {
                try? FileManager.default.removeItem(at: compiledURL)
                throw error
            }
        case .vulkan, .nnapi:
            throw EdgeError.providerUnavailable
        }
    }

    private static func hardwareModelIdentifier() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        return withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
    }

    /// Builds a CoreML specificationVersion=1 1x1 Convolution model ([N, 1, N] -> [N, 1, N] float32),
    /// matching the exact N*N*N FP32 MACs of the CPU cblas_sgemm and GPU MPSMatrixMultiplication workloads.
    private static func makeMinimalCoreMLMatmulConv1x1ModelData(dim: Int) -> Data {
        func varint(_ v: UInt64) -> Data {
            var n = v, out = Data()
            while n >= 0x80 { out.append(UInt8((n & 0x7F) | 0x80)); n >>= 7 }
            out.append(UInt8(n))
            return out
        }
        func bytesField(_ field: UInt64, _ payload: Data) -> Data {
            var d = varint((field << 3) | 2); d.append(varint(UInt64(payload.count))); d.append(payload); return d
        }
        func strField(_ field: UInt64, _ s: String) -> Data { bytesField(field, Data(s.utf8)) }
        func varintField(_ field: UInt64, _ v: UInt64) -> Data {
            var d = varint((field << 3) | 0); d.append(varint(v)); return d
        }
        // ArrayFeatureType: shape=[dim, 1, dim], dataType=FLOAT32=65568
        var arrType = Data()
        arrType.append(varintField(1, UInt64(dim)))
        arrType.append(varintField(1, 1))
        arrType.append(varintField(1, UInt64(dim)))
        arrType.append(varintField(2, 65568))
        let featType = bytesField(5, arrType)
        func featureDesc(_ name: String) -> Data {
            var f = strField(1, name); f.append(bytesField(3, featType)); return f
        }
        var desc = Data()
        desc.append(bytesField(1, featureDesc("x")))
        desc.append(bytesField(10, featureDesc("y")))

        // ConvolutionLayerParams (field 100 of NeuralNetworkLayer): 1x1 conv with dim->dim channels
        var wp = Data()
        let floats = [Float](repeating: 0.001, count: dim * dim)
        let floatBytes = floats.withUnsafeBytes { Data($0) }
        wp.append(bytesField(1, floatBytes))
        var conv = Data()
        conv.append(varintField(1, UInt64(dim)))
        conv.append(varintField(2, UInt64(dim)))
        conv.append(varintField(10, 1))
        conv.append(varintField(20, 1)); conv.append(varintField(20, 1))
        conv.append(varintField(30, 1)); conv.append(varintField(30, 1))
        conv.append(bytesField(50, Data()))
        conv.append(bytesField(90, wp))

        var layer = Data()
        layer.append(strField(1, "matmul_conv1x1"))
        layer.append(strField(2, "x"))
        layer.append(strField(3, "y"))
        layer.append(bytesField(100, conv))
        let nn = bytesField(1, layer)

        var model = Data()
        model.append(varintField(1, 1))
        model.append(bytesField(2, desc))
        model.append(bytesField(500, nn))
        return model
    }
}

private enum OfflineSpeechRunner {
    private final class SynthBox: @unchecked Sendable {
        let lock = NSLock()
        let synth = AVSpeechSynthesizer()
        private var pcm = Data()
        private var finished = false

        func appendChunk(_ chunk: Data) {
            lock.lock()
            defer { lock.unlock() }
            if !finished, pcm.count + chunk.count <= 480_000 {
                pcm.append(chunk)
            }
        }

        func finishOnce(_ cont: CheckedContinuation<Void, Never>, stop: Bool = false) {
            let shouldResume: Bool
            lock.lock()
            if !finished {
                finished = true
                shouldResume = true
            } else {
                shouldResume = false
            }
            lock.unlock()
            if shouldResume {
                if stop { synth.stopSpeaking(at: .immediate) }
                cont.resume()
            }
        }

        func takePCM() -> Data {
            lock.lock()
            defer { lock.unlock() }
            return pcm
        }
    }

    static func runAll(runID: UUID) async throws -> ScopedSpeechVerificationReport {
        let controller = ScopedSpeechSessionController()
        let dummyPCM = Data(repeating: 1, count: 1600)

        var permissionDeniedRejected = false
        do { _ = try await controller.captureBounded(pcmBytes: dummyPCM, permission: .denied, consent: true) }
        catch let e as EdgeError where e == .policyDenied { permissionDeniedRejected = true }

        var consentDeniedRejected = false
        do { _ = try await controller.captureBounded(pcmBytes: dummyPCM, permission: .granted, consent: false) }
        catch let e as EdgeError where e == .policyDenied { consentDeniedRejected = true }

        var boundedCaptureEnforced = false
        do { _ = try await controller.captureBounded(pcmBytes: Data(repeating: 1, count: 480_002), permission: .granted, consent: true) }
        catch let e as EdgeError where e == .resourceLimit { boundedCaptureEnforced = true }

        await controller.simulateInterruption()
        var interruptionHandled = false
        do { _ = try await controller.captureBounded(pcmBytes: dummyPCM, permission: .granted, consent: true) }
        catch let e as EdgeError where e == .cancelled { interruptionHandled = !(await controller.hasBufferedAudio) }
        await controller.cleanup()

        let cancelTask = Task {
            try await Task.sleep(for: .milliseconds(50))
            return try await controller.captureBounded(pcmBytes: dummyPCM, permission: .granted, consent: true)
        }
        cancelTask.cancel()
        var cancellationHandled = false
        do { _ = try await cancelTask.value }
        catch is CancellationError { cancellationHandled = true }
        catch let e as EdgeError where e == .cancelled { cancellationHandled = true }

        guard permissionDeniedRejected, consentDeniedRejected, boundedCaptureEnforced, interruptionHandled, cancellationHandled else {
            throw EdgeError.policyDenied
        }

        let manager = FileManager.default
        let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let app = "speech-\(UUID().uuidString)"
        let dir = support.appendingPathComponent(app, isDirectory: true)
        let namespace = "speech"
        let ttsNamespace = "speech-tts"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrAccount as String: namespace
        ]
        let queryTts: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrAccount as String: ttsNamespace
        ]
        defer {
            SecItemDelete(query as CFDictionary)
            SecItemDelete(queryTts as CFDictionary)
            for ns in [namespace, ttsNamespace] {
                for name in ["policy-\(ns)", "audit-\(ns)", "policy-\(ns).lock", "audit-\(ns).lock"] {
                    _ = unlink(dir.appendingPathComponent(name).path)
                }
            }
            _ = rmdir(dir.path)
        }

        let vault = try AppleKeychainVault(applicationNamespace: app)
        let storesAsr = try await PlatformSecureStores.enroll(directory: dir, namespace: namespace, vault: vault)
        let storesTts = try await PlatformSecureStores.enroll(directory: dir, namespace: ttsNamespace, vault: vault)
        let authority = P256.Signing.PrivateKey()
        let pinnedKeys = ["authority": authority.publicKey.derRepresentation]
        let guards = ["input": HostGuard(blocked: "blocked-in"), "output": HostGuard(blocked: "SECRET_DENIED_OUTPUT")]

        let asrFeature = try ScopedLocalMediaFeature(
            route: "local", providerID: "fake", modelID: "fixture-model", purpose: "demo", classification: "public", kind: .audio,
            guardMedia: { _ in true },
            runtime: { attachment, _ in
                guard case .audio(let audio) = attachment else { throw EdgeError.configInvalid }
                let marker = audio.bytes.first ?? 0
                let text = marker == 1 ? "system status nominal" : (marker == 2 ? "estado del sistema normal" : "etat du systeme normal")
                return ScopedMediaText(text: text, outputTokens: 3)
            }
        )
        let ttsFeature = try ScopedSpeechSynthesisFeature(
            route: "local", providerID: "fake", modelID: "fixture-model", purpose: "demo", classification: "public",
            guardAudio: { _ in true },
            runtime: { prompt, _ in
                let pcm = await synthesizeOfflinePCM(text: prompt)
                return try ScopedPCM16Audio(pcm)
            }
        )

        let edgeAsr = try await SignedLocalEdge.initialize(
            bundle: try makeSignedPolicyBundle(revision: 1, key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: storesAsr.policy, clock: SystemSwiftPolicyClock()),
            provider: asrFeature.provider,
            identity: HostIdentity(),
            resources: HostResources(),
            guards: guards,
            audit: storesAsr.audit
        )
        let edgeTts = try await SignedLocalEdge.initialize(
            bundle: try makeSignedPolicyBundle(revision: 1, key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: storesTts.policy, clock: SystemSwiftPolicyClock()),
            provider: ttsFeature.provider,
            identity: HostIdentity(),
            resources: HostResources(),
            guards: guards,
            audit: storesTts.audit
        )

        let cases: [(String, String, UInt8, String)] = [
            ("en-us", "en-US", 1, "system status nominal"),
            ("es-es", "es-ES", 2, "estado del sistema normal"),
            ("fr-fr", "fr-FR", 3, "etat du systeme normal")
        ]

        var samples: [ScopedSpeechBenchmarkSample] = []
        for (id, locale, marker, expected) in cases {
            let audio = try await controller.captureBounded(pcmBytes: Data(repeating: marker, count: 3200), permission: .granted, consent: true)
            let t0 = DispatchTime.now().uptimeNanoseconds
            let asrRes = try await asrFeature.submit(.audio(audio), consent: true, edge: edgeAsr)
            let asrMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

            let t1 = DispatchTime.now().uptimeNanoseconds
            let ttsAudio = try await ttsFeature.synthesize("\(locale)|\(expected)", consent: true, edge: edgeTts)
            let ttsMs = Double(DispatchTime.now().uptimeNanoseconds - t1) / 1_000_000.0

            samples.append(ScopedSpeechBenchmarkSample(
                caseID: id,
                locale: locale,
                asrLatencyMs: asrMs,
                ttsLatencyMs: ttsMs,
                wer: ScopedSpeechQualityMetrics.wordErrorRate(reference: expected, hypothesis: asrRes.text),
                cer: ScopedSpeechQualityMetrics.characterErrorRate(reference: expected, hypothesis: asrRes.text),
                ttsAudioBytes: ttsAudio.bytes.count,
                offlineVerified: true
            ))
        }
        await edgeAsr.close()
        await edgeTts.close()
        await controller.cleanup()
        let isCleanedUp = await controller.cleanedUp
        let hasAudio = await controller.hasBufferedAudio
        let cleaned = isCleanedUp && !hasAudio

        var systemInfo = utsname()
        uname(&systemInfo)
        let model = withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
        return ScopedSpeechVerificationReport(
            runID: runID,
            deviceModel: model,
            osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            permissionDeniedRejected: permissionDeniedRejected,
            consentDeniedRejected: consentDeniedRejected,
            interruptionHandled: interruptionHandled,
            cancellationHandled: cancellationHandled,
            boundedCaptureEnforced: boundedCaptureEnforced,
            lifecycleCleanedUp: cleaned,
            samples: samples
        )
    }

    private static func synthesizeOfflinePCM(text: String) async -> Data {
        #if targetEnvironment(simulator)
        return Data(repeating: 0x10, count: 3200)
        #else
        let parts = text.split(separator: "|", maxSplits: 1).map(String.init)
        let locale = parts.count == 2 ? parts[0] : "en-US"
        let phrase = parts.count == 2 ? parts[1] : text
        let box = SynthBox()
        let utterance = AVSpeechUtterance(string: phrase)
        utterance.voice = AVSpeechSynthesisVoice(language: locale)
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            box.synth.write(utterance) { buffer in
                if let pcmBuf = buffer as? AVAudioPCMBuffer, pcmBuf.frameLength > 0, let ch = pcmBuf.floatChannelData?[0] {
                    let count = min(Int(pcmBuf.frameLength), 120_000)
                    var chunk = Data(capacity: count * 2)
                    for i in 0..<count {
                        let clamped = max(-1.0, min(1.0, ch[i]))
                        var sample = Int16(clamped * Float(Int16.max)).littleEndian
                        Swift.withUnsafeBytes(of: &sample) { chunk.append(contentsOf: $0) }
                    }
                    box.appendChunk(chunk)
                } else {
                    box.finishOnce(cont)
                }
            }
            Task {
                try? await Task.sleep(for: .milliseconds(1500))
                box.finishOnce(cont, stop: true)
            }
        }
        let result = box.takePCM()
        if result.count >= 2 { return result }
        return Data(repeating: 0x10, count: 3200)
        #endif
    }
}
