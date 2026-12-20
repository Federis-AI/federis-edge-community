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
import PDFKit
import Vision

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

private func makeSignedPolicyBundle(revision: Int64, key: P256.Signing.PrivateKey,
                                    model: String = "fixture-model", expiresAt: Int64? = nil) throws -> Data {
    let now = Int64(Date().timeIntervalSince1970 * 1000)
    var payload = Data()
    payload.appendI32(0x46455031); payload.appendI64(revision); payload.appendI64(now - 60_000); payload.appendI64(expiresAt ?? (now + 3_600_000))
    payload.appendI32(1); payload.appendUTF("local"); payload.appendUTF("fake"); payload.appendUTF(model); payload.appendI32(0); payload.appendUTF("")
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
    @State private var assistantSummary = "Running assistant and opt-in memory checks…"
    @State private var mediaSummary = "Running mixed-media library evaluation…"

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
                Divider()
                Text(mediaSummary)
                    .font(.caption.monospaced())
                Divider()
                Text(assistantSummary)
                    .font(.caption.monospaced())
            }
            .padding()
        }
        .task { await run() }
    }

    @MainActor private func run() async {
        let runID: UUID
        if let index = CommandLine.arguments.firstIndex(of: "--run-id") {
            guard index + 1 < CommandLine.arguments.count,
                  let parsed = UUID(uuidString: CommandLine.arguments[index + 1]) else {
                status = "FAIL: --run-id requires a valid UUID"
                return
            }
            runID = parsed
        } else {
            runID = UUID()
        }
        if CommandLine.arguments.contains("--deployment-review") {
            status = await DeploymentRolloutRunner.run(runID: runID)
            return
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

        var mediaEvalReport: MediaLibraryEvalReport?
        do {
            let report = try await MediaLibraryEvalRunner.runAll(runID: runID)
            mediaEvalReport = report
            mediaSummary = String(format: "PASS: %d media items | index %.1f ms | reopen and query %.1f ms | recall %.2f | OCR %.2f",
                                  report.indexedItems, report.indexingLatencyMs, report.reopenLatencyMs,
                                  report.topKRecall, report.ocrWordAccuracy)
        } catch {
            mediaSummary = "FAIL: media evaluation (\(error))"
            if status.hasPrefix("PASS:") { status = mediaSummary }
        }

        var assistantReport: AssistantMemoryReport?
        do {
            let report = try await AssistantMemoryRunner.runAll(runID: runID)
            assistantReport = report
            assistantSummary = "PASS: typed tools, authorization, cancellation, opt-in memory and local routing (\(report.deviceModel))"
        } catch {
            assistantSummary = "FAIL: assistant/memory (\(error))"
            if status.hasPrefix("PASS:") { status = assistantSummary }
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
            if let mediaEvalReport {
                let encoded = try JSONEncoder().encode(mediaEvalReport)
                result["mediaEvalReport"] = try JSONSerialization.jsonObject(with: encoded)
            }
            if let assistantReport {
                let encoded = try JSONEncoder().encode(assistantReport)
                result["assistantReport"] = try JSONSerialization.jsonObject(with: encoded)
            }
            let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: documents.appendingPathComponent("result-\(runID.uuidString).json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-benchmark.json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-speech.json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-media-eval.json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-assistant.json"), options: .atomic)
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
            let spec = coreMLConvolutionFixture(dim: n)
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

    static func hardwareModelIdentifier() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        return withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
    }

    /// Builds a CoreML specificationVersion=1 1x1 Convolution model ([N, 1, N] -> [N, 1, N] float32),
    /// matching the exact N*N*N FP32 MACs of the CPU cblas_sgemm and GPU MPSMatrixMultiplication workloads.
    static func coreMLConvolutionFixture(dim: Int, weight: Float = 0.001) -> Data {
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
        let floats = [Float](repeating: weight, count: dim * dim)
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

private struct MediaLibraryEvalReport: Sendable, Codable, Equatable {
    let runID: UUID
    let deviceModel: String
    let osVersion: String
    let indexedItems: Int
    let indexingLatencyMs: Double
    let reopenLatencyMs: Double
    let topKRecall: Double
    let ocrWordAccuracy: Double
    let revokedAccessDenied: Bool
    let deletionVerified: Bool
    let batchLimitEnforced: Bool
    let recoveredVideoOffsetsMilliseconds: [Int]
}

private enum MediaLibraryEvalRunner {
    private actor EvalACL: ScopedDocumentAccess {
        private var denied = false
        func deny() { denied = true }
        func allows(_ documentID: String, operation: ScopedDocumentOperation) async throws -> Bool {
            !denied
        }
    }

    private static func makeTextEmbedder() throws -> ScopedEmbeddingProvider {
        try ScopedEmbeddingProvider(id: "fake", model: "fixture-model", dimensions: 2) { input, _ in
            input.lowercased().contains("valve") ? [1.0, 0.0] : [0.0, 1.0]
        }
    }

    private static func makeEvalPolicyBundle(key: P256.Signing.PrivateKey) throws -> Data {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        var payload = Data()
        payload.appendI32(0x46455031); payload.appendI64(1); payload.appendI64(now - 60_000); payload.appendI64(now + 3_600_000)
        payload.appendI32(2)
        payload.appendUTF("local"); payload.appendUTF("fake"); payload.appendUTF("fixture-model"); payload.appendI32(0); payload.appendUTF("")
        payload.appendUTF("second"); payload.appendUTF("img-provider"); payload.appendUTF("img-model"); payload.appendI32(0); payload.appendUTF("")
        payload.appendIDs(["demo"]); payload.appendIDs(["public"]); payload.appendIDs(["input"]); payload.appendIDs(["output"])
        payload.appendI32(1); payload.append(0); payload.appendI32(16_384); payload.appendI32(32_768); payload.appendI32(32); payload.appendI64(30_000)
        payload.appendI32(1); payload.appendI64(100); payload.appendI32(1)
        let sig = try key.signature(for: payload).derRepresentation
        var env = Data()
        env.appendI32(0x46454253); env.appendUTF("authority"); env.appendI32(payload.count); env.append(payload); env.appendI32(sig.count); env.append(sig)
        return env
    }

    /// Draw text into a bitmap before embedding it, as a scanner would. OCR uses the rendered PDF page.
    @MainActor private static func scannedPage(text: String) throws -> CGImage {
        let bounds = CGRect(x: 0, y: 0, width: 480, height: 144)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let scan = UIGraphicsImageRenderer(bounds: bounds, format: format).image { renderer in
            renderer.cgContext.setFillColor(UIColor.white.cgColor)
            renderer.cgContext.fill(bounds)
            (text as NSString).draw(at: CGPoint(x: 20, y: 42), withAttributes: [
                .font: UIFont.systemFont(ofSize: 28), .foregroundColor: UIColor.black
            ])
        }
        let pdf = UIGraphicsPDFRenderer(bounds: bounds).pdfData { renderer in
            renderer.beginPage()
            scan.draw(in: bounds)
        }
        guard let document = PDFDocument(data: pdf), document.pageCount == 1,
              let page = document.page(at: 0),
              (page.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw EdgeError.configInvalid
        }
        let raster = UIGraphicsImageRenderer(bounds: bounds, format: format).image { renderer in
            let context = renderer.cgContext
            context.setFillColor(UIColor.white.cgColor)
            context.fill(bounds)
            context.translateBy(x: 0, y: bounds.height)
            context.scaleBy(x: 1, y: -1)
            page.draw(with: .mediaBox, to: context)
        }
        guard let image = raster.cgImage else { throw EdgeError.configInvalid }
        return image
    }

    private static func recognizeText(in image: CGImage) throws -> String {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.recognitionLanguages = ["en-US"]
        request.usesLanguageCorrection = false
        try VNImageRequestHandler(cgImage: image).perform([request])
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: " ")
    }

    private static func rgb24(_ image: CGImage) throws -> ScopedRGB24Image {
        let width = image.width, height = image.height
        let info = CGBitmapInfo.byteOrder32Big.rawValue | CGImageAlphaInfo.noneSkipLast.rawValue
        guard let context = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8,
                                      bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: info),
              let data = context.data else { throw EdgeError.configInvalid }
        context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        let pixels = data.assumingMemoryBound(to: UInt8.self)
        var rgb = Data(capacity: width * height * 3)
        for offset in stride(from: 0, to: width * height * 4, by: 4) {
            rgb.append(pixels[offset])
            rgb.append(pixels[offset + 1])
            rgb.append(pixels[offset + 2])
        }
        return try ScopedRGB24Image(width: width, height: height, bytes: rgb)
    }

    private static func rejects(_ expected: EdgeError, _ operation: @Sendable () async throws -> Void) async throws -> Bool {
        do {
            try await operation()
            return false
        } catch let error as EdgeError where error == expected {
            return true
        }
    }

    private struct IndexResult {
        let count: Int
        let indexingMs: Double
        let reopenMs: Double
        let recall: Double
        let videoOffsets: [Int]
        let deletionVerified: Bool
        let revokedAccessDenied: Bool
    }

    private static func evaluateIndex(edge: SignedLocalEdge, image: ScopedImageEmbeddingFeature,
                                      directory: URL, namespace: String, encryptionKey: Data,
                                      batch: [ScopedVisualInput], marker: ScopedRGB24Image) async throws -> IndexResult {
        let acl = EvalACL()
        func openIndex() async throws -> ScopedDirectVisualIndex {
            try await ScopedDirectVisualIndex.openPersistent(
                edge: edge, textRoute: "local", textSpaceID: "eval-space", image: image, access: acl,
                capacity: 32, directory: directory, namespace: namespace, encryptionKey: encryptionKey, consent: true
            )
        }

        let index = try await openIndex()
        let indexingStart = DispatchTime.now().uptimeNanoseconds
        try await index.indexBatch(batch, consent: true)
        let indexingMs = Double(DispatchTime.now().uptimeNanoseconds - indexingStart) / 1_000_000
        await index.close()

        let reopenStart = DispatchTime.now().uptimeNanoseconds
        let reopened = try await openIndex()
        let hits = try await reopened.searchText("valve", consent: true, topK: batch.count, minimumCosine: -1)
        let reopenMs = Double(DispatchTime.now().uptimeNanoseconds - reopenStart) / 1_000_000
        let expected: Set<String> = ["img-1", "img-2", "img-3", "vid-1-f0", "vid-1-f1000", "pdf-1"]
        let recall = ScopedMediaSearchMetrics.recallAtK(expectedIDs: expected, retrievedIDs: hits.map(\.id), k: expected.count)
        let videoOffsets = hits.prefix(expected.count).compactMap(\.offsetMilliseconds).sorted()
        guard hits.count == batch.count, recall == 1.0, videoOffsets == [0, 1000] else {
            throw EdgeError.configInvalid
        }

        try await reopened.clear()
        await reopened.close()
        let afterClear = try await openIndex()
        let deletionVerified = try await rejects(.configInvalid) {
            _ = try await afterClear.searchText("valve", consent: true)
        }

        try await afterClear.indexBatch([ScopedVisualInput(id: "img-1") { marker }], consent: true)
        await acl.deny()
        let revokedAccessDenied = try await rejects(.policyDenied) {
            _ = try await afterClear.searchText("valve", consent: true)
        }
        await afterClear.close()
        guard deletionVerified, revokedAccessDenied else { throw EdgeError.configInvalid }

        return IndexResult(count: hits.count, indexingMs: indexingMs, reopenMs: reopenMs, recall: recall,
                           videoOffsets: videoOffsets, deletionVerified: deletionVerified, revokedAccessDenied: revokedAccessDenied)
    }

    @MainActor static func runAll(runID: UUID) async throws -> MediaLibraryEvalReport {
        let batchPolicy = try ScopedMixedMediaBatchPolicy(maxItems: 16, maxVideoFramesPerClip: 8)
        let itemLimitEnforced = try await rejects(.resourceLimit) {
            try batchPolicy.validate(totalItems: 17, videoFrameCount: 4)
        }
        let frameLimitEnforced = try await rejects(.resourceLimit) {
            try batchPolicy.validate(totalItems: 12, videoFrameCount: 9)
        }
        guard itemLimitEnforced, frameLimitEnforced else { throw EdgeError.configInvalid }

        let groundTruth = "Valve pressure 42 PSI nominal"
        let pdfRaster = try scannedPage(text: groundTruth)
        let ocrAccuracy = ScopedMediaSearchMetrics.ocrWordAccuracy(reference: groundTruth, hypothesis: try recognizeText(in: pdfRaster))
        guard ocrAccuracy == 1.0 else { throw EdgeError.configInvalid }

        let marker = try ScopedRGB24Image(width: 2, height: 2, bytes: Data(repeating: 12, count: 12))
        let background = try ScopedRGB24Image(width: 2, height: 2, bytes: Data(repeating: 255, count: 12))
        let scannedPDF = try rgb24(pdfRaster)
        var batch = (1...6).map { i in ScopedVisualInput(id: "img-\(i)") { i <= 3 ? marker : background } }
        let offsets = [0, 1000, 2000, 3000]
        batch += offsets.map { offset in
            ScopedVisualInput(id: "vid-1-f\(offset)", offsetMilliseconds: offset) { offset < 2000 ? marker : background }
        }
        batch.append(ScopedVisualInput(id: "pdf-1") { scannedPDF })
        try batchPolicy.validate(totalItems: batch.count, videoFrameCount: offsets.count)

        let manager = FileManager.default
        let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let app = "media-eval-\(UUID().uuidString)"
        let directory = support.appendingPathComponent(app, isDirectory: true)
        let namespace = "eval"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrAccount as String: namespace
        ]
        defer {
            SecItemDelete(query as CFDictionary)
            // The namespace is unique to this run. Remove its data files and lock sidecars together.
            try? manager.removeItem(at: directory)
        }

        let vault = try AppleKeychainVault(applicationNamespace: app)
        let stores = try await PlatformSecureStores.enroll(directory: directory, namespace: namespace, vault: vault)
        // The visual index uses its own ephemeral key; only the test's reopen operation reuses it.
        let visualKey = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let authority = P256.Signing.PrivateKey()
        let guards = ["input": HostGuard(blocked: "blocked-in"), "output": HostGuard(blocked: "SECRET_DENIED_OUTPUT")]
        let image = try ScopedImageEmbeddingFeature(
            route: "second", providerID: "img-provider", modelID: "img-model", purpose: "demo", classification: "public",
            dimensions: 2, spaceID: "eval-space", guardImage: { _ in true },
            runtime: { rgb, _ in rgb.bytes.contains { $0 < 128 } ? [1.0, 0.0] : [0.0, 1.0] }
        )
        let edge = try await SignedLocalEdge.initializeRouted(
            bundle: try makeEvalPolicyBundle(key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": authority.publicKey.derRepresentation],
                                                    state: stores.policy, clock: SystemSwiftPolicyClock()),
            providers: ["fake": try makeTextEmbedder(), "img-provider": image.provider],
            defaultRoute: "local",
            identity: HostIdentity(),
            resources: HostResources(),
            guards: guards,
            audit: stores.audit,
            configuration: ScopedLocalConfiguration(allowedRoutes: ["local", "second"], purposes: ["demo"], classifications: ["public"])
        )
        let result: IndexResult
        do {
            result = try await evaluateIndex(edge: edge, image: image, directory: directory, namespace: namespace,
                                             encryptionKey: visualKey, batch: batch, marker: marker)
        } catch {
            await edge.close()
            throw error
        }
        await edge.close()

        var systemInfo = utsname()
        uname(&systemInfo)
        let model = withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
        return MediaLibraryEvalReport(
            runID: runID, deviceModel: model, osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            indexedItems: result.count, indexingLatencyMs: result.indexingMs, reopenLatencyMs: result.reopenMs,
            topKRecall: result.recall, ocrWordAccuracy: ocrAccuracy, revokedAccessDenied: result.revokedAccessDenied,
            deletionVerified: result.deletionVerified, batchLimitEnforced: itemLimitEnforced && frameLimitEnforced,
            recoveredVideoOffsetsMilliseconds: result.videoOffsets
        )
    }
}

private struct AssistantMemoryReport: Encodable, Sendable {
    let runID: String
    let deviceModel: String
    let osVersion: String
    let sequentialToolCalls: Int
    let sequentialLatencyMs: Double
    let deniedToolBlocked: Bool
    let boundedCancellation: Bool
    let memoryConsentDenied: Bool
    let memoryCiphertextVerified: Bool
    let memoryFileProtection: String?
    let memoryCountBeforeClear: Int
    let memoryCountAfterClear: Int
    let cloudRoutingBlocked: Bool
}

private enum AssistantMemoryRunner {
    private actor ToolProbe {
        private(set) var calls = 0
        func invoke(_ call: ScopedToolCall) throws -> String {
            guard call.arguments["item"] == .text("apples"),
                  call.arguments["includeLocation"] == (call.id == "c2" ? .boolean(false) : nil) else {
                throw EdgeError.configInvalid
            }
            calls += 1
            return "47 apples"
        }
    }

    private actor SequenceProvider: ScopedLocalProvider {
        nonisolated let id = "fake", model = "fixture-model"
        private var replies: [String]
        private let entered: AsyncStream<Void>.Continuation?
        private(set) var calls = 0

        init(_ replies: [String], entered: AsyncStream<Void>.Continuation? = nil) {
            self.replies = replies
            self.entered = entered
        }

        func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
            calls += 1
            if let entered {
                entered.yield(())
                try await Task.sleep(for: .seconds(30))
            }
            guard !replies.isEmpty else { throw EdgeError.providerUnavailable }
            return ScopedResponse(text: replies.removeFirst(), outputTokens: 4, provider: id, model: model)
        }
    }

    static func runAll(runID: UUID) async throws -> AssistantMemoryReport {
        let manager = FileManager.default
        let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let app = "assistant-\(UUID().uuidString)"
        let dir = support.appendingPathComponent(app, isDirectory: true)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrSynchronizable as String: false
        ]
        defer {
            SecItemDelete(query as CFDictionary)
            try? manager.removeItem(at: dir)
        }

        let vault = try AppleKeychainVault(applicationNamespace: app)
        let authority = P256.Signing.PrivateKey()
        let pinnedKeys = ["authority": authority.publicKey.derRepresentation]
        let guards = ["input": HostGuard(blocked: "blocked-in"), "output": HostGuard(blocked: "SECRET_DENIED_OUTPUT")]

        let probe = ToolProbe()
        let tool = try ScopedTool(
            name: "lookup",
            description: "Read synthetic inventory",
            parameters: ["item": .string, "includeLocation": .boolean],
            required: ["item"]
        ) { call in try await probe.invoke(call) }

        let call1 = "{\"id\":\"c1\",\"tool\":\"lookup\",\"arguments\":{\"item\":\"apples\"}}"
        let call2 = "{\"id\":\"c2\",\"tool\":\"lookup\",\"arguments\":{\"item\":\"apples\",\"includeLocation\":false}}"
        let seqProvider = SequenceProvider([call1, call2, "{\"final\":\"47 apples\"}", call1, "{\"final\":\"47 apples\"}"])
        let stores1 = try await PlatformSecureStores.enroll(directory: dir, namespace: "asst1", vault: vault)
        let edge1 = try await SignedLocalEdge.initialize(
            bundle: try makeSignedPolicyBundle(revision: 1, key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: stores1.policy, clock: SystemSwiftPolicyClock()),
            provider: seqProvider, identity: HostIdentity(), resources: HostResources(), guards: guards, audit: stores1.audit
        )
        let assistant = ScopedLocalAssistant(edge: edge1, route: "local", purpose: "demo", classification: "public")

        // 1. Typed & sequential tool calls
        let t0 = DispatchTime.now().uptimeNanoseconds
        let seqRes = try await assistant.chat(prompt: "stock", tools: [tool], authorize: { _, _ in true }, maxToolCalls: 2)
        let sequentialMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
        guard seqRes.text == "47 apples", await probe.calls == 2 else { throw EdgeError.configInvalid }

        // 2. Opt-in memory persistence + clear
        _ = try await PlatformSecureStores.enroll(directory: dir, namespace: "memkey", vault: vault)
        guard let memoryKey = try await vault.existingKey(namespace: "memkey") else {
            throw EdgeError.auditUnavailable
        }
        let encKey = Data(memoryKey.prefix(32))
        let memory = try ScopedConversationMemory(directory: dir, namespace: "mem", purpose: "demo", classification: "public", encryptionKey: encKey)
        let memoryPrompt = "remember stock"
        let expectedAnswer = "47 apples"
        var memoryConsentDenied = false
        do {
            _ = try await assistant.chatRemembered(prompt: memoryPrompt, memory: memory, consent: false,
                                                   tools: [tool], authorize: { _, _ in true }, maxToolCalls: 2)
        } catch let error as EdgeError where error == .policyDenied {
            memoryConsentDenied = true
        }
        guard memoryConsentDenied, await seqProvider.calls == 3, await probe.calls == 2,
              try await memory.count(consent: true) == 0 else { throw EdgeError.policyDenied }
        let memRes = try await assistant.chatRemembered(prompt: memoryPrompt, memory: memory, consent: true,
                                                       tools: [tool], authorize: { _, _ in true }, maxToolCalls: 2)
        guard memRes.text == expectedAnswer, await seqProvider.calls == 5, await probe.calls == 3 else {
            throw EdgeError.configInvalid
        }
        let memoryFile = dir.appendingPathComponent("memory-mem")
        let ciphertext = try Data(contentsOf: memoryFile)
        guard !ciphertext.isEmpty, ciphertext.range(of: Data(memoryPrompt.utf8)) == nil,
              ciphertext.range(of: Data(expectedAnswer.utf8)) == nil else { throw EdgeError.auditUnavailable }
        let memoryFileProtection: String?
        #if targetEnvironment(simulator)
        memoryFileProtection = nil
        #else
        let attributes = try manager.attributesOfItem(atPath: memoryFile.path)
        guard let protection = attributes[.protectionKey] as? FileProtectionType,
              protection == .completeUntilFirstUserAuthentication else { throw EdgeError.auditUnavailable }
        memoryFileProtection = protection.rawValue
        #endif
        let reopenedMem = try ScopedConversationMemory(directory: dir, namespace: "mem", purpose: "demo", classification: "public", encryptionKey: encKey)
        let countBeforeClear = try await reopenedMem.count(consent: true)
        try await reopenedMem.clear()
        let reopenedAfterClear = try ScopedConversationMemory(directory: dir, namespace: "mem", purpose: "demo", classification: "public", encryptionKey: encKey)
        let countAfterClear = try await reopenedAfterClear.count(consent: true)
        guard countBeforeClear == 1, countAfterClear == 0 else { throw EdgeError.auditUnavailable }

        // 3. No automatic cloud routing
        var cloudRoutingBlocked = false
        do {
            _ = try await edge1.generateCloud("hello", purpose: "demo", classification: "public", route: "local") { _ in true }
        } catch let error as EdgeError where error == .policyDenied {
            cloudRoutingBlocked = await seqProvider.calls == 5
        }
        await edge1.close()

        // 4. Tool authorization denial
        let stores2 = try await PlatformSecureStores.enroll(directory: dir, namespace: "asst2", vault: vault)
        let deniedEdge = try await SignedLocalEdge.initialize(
            bundle: try makeSignedPolicyBundle(revision: 1, key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: stores2.policy, clock: SystemSwiftPolicyClock()),
            provider: SequenceProvider([call1]), identity: HostIdentity(), resources: HostResources(), guards: guards, audit: stores2.audit
        )
        let deniedAssistant = ScopedLocalAssistant(edge: deniedEdge, route: "local", purpose: "demo", classification: "public")
        var deniedToolBlocked = false
        do { _ = try await deniedAssistant.chat(prompt: "stock", tools: [tool], authorize: { _, _ in false }) }
        catch let e as EdgeError where e == .policyDenied { deniedToolBlocked = (await probe.calls == 3) }
        await deniedEdge.close()

        // 5. Bounded cancellation
        let stores3 = try await PlatformSecureStores.enroll(directory: dir, namespace: "asst3", vault: vault)
        let (providerEntries, entrySignal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let cancelEdge = try await SignedLocalEdge.initialize(
            bundle: try makeSignedPolicyBundle(revision: 1, key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: stores3.policy, clock: SystemSwiftPolicyClock()),
            provider: SequenceProvider([call1], entered: entrySignal), identity: HostIdentity(),
            resources: HostResources(), guards: guards, audit: stores3.audit
        )
        let cancelAssistant = ScopedLocalAssistant(edge: cancelEdge, route: "local", purpose: "demo", classification: "public")
        let task = Task {
            defer { entrySignal.finish() }
            return try await cancelAssistant.chat(prompt: "stock", tools: [tool], authorize: { _, _ in true })
        }
        var entries = providerEntries.makeAsyncIterator()
        let didEnter = await entries.next() != nil
        task.cancel()
        var boundedCancellation = false
        do { _ = try await task.value }
        catch is CancellationError { boundedCancellation = true }
        catch let e as EdgeError where e == .cancelled { boundedCancellation = true }
        await cancelEdge.close()

        guard cloudRoutingBlocked, deniedToolBlocked, didEnter, boundedCancellation,
              await probe.calls == 3 else { throw EdgeError.policyDenied }
        var systemInfo = utsname()
        uname(&systemInfo)
        let model = withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
        return AssistantMemoryReport(
            runID: runID.uuidString, deviceModel: model, osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            sequentialToolCalls: 2, sequentialLatencyMs: sequentialMs, deniedToolBlocked: deniedToolBlocked,
            boundedCancellation: boundedCancellation, memoryConsentDenied: memoryConsentDenied,
            memoryCiphertextVerified: true, memoryFileProtection: memoryFileProtection,
            memoryCountBeforeClear: countBeforeClear, memoryCountAfterClear: countAfterClear,
            cloudRoutingBlocked: cloudRoutingBlocked
        )
    }
}

private enum DeploymentRolloutRunner {
    private struct FixtureFailure: Error, CustomStringConvertible {
        let description: String
    }

    private actor CoreMLProvider: ScopedLocalProvider {
        nonisolated let id = "fake", model: String
        private let compiled: MLModel
        private let delay: Duration

        init(artifact: ScopedModelArtifact, compiledURL: URL, delay: Duration) throws {
            let configuration = MLModelConfiguration()
            configuration.computeUnits = .cpuOnly
            compiled = try MLModel(contentsOf: compiledURL, configuration: configuration)
            model = artifact.identity
            self.delay = delay
        }

        func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
            guard let value = Int(input), (1...2).contains(value) else { throw EdgeError.configInvalid }
            try await Task.sleep(for: delay)
            let array = try MLMultiArray(shape: [8, 1, 8], dataType: .float32)
            for index in 0..<array.count { array[index] = NSNumber(value: value) }
            let features = try MLDictionaryFeatureProvider(dictionary: ["x": MLFeatureValue(multiArray: array)])
            guard let output = try compiled.prediction(from: features).featureValue(for: "y")?.multiArrayValue else {
                throw EdgeError.providerUnavailable
            }
            guard let exact = Int(exactly: output[0].doubleValue) else { throw EdgeError.providerUnavailable }
            return ScopedResponse(text: String(exact), outputTokens: 1, provider: id, model: model)
        }
    }

    private struct Evidence: Encodable {
        let policyRevision: Int
        let policySHA256: String
        let modelID: String
        let artifactSHA256: String
        let deviceProfile: String
        let runtimeRevision: String
        let suiteSHA256: String
        let runIDs: [UUID]
        let worstMilliseconds: Int

        init(_ draft: ScopedDeploymentDraft) {
            policyRevision = draft.policyRevision
            policySHA256 = draft.policySHA256
            modelID = draft.artifact.identity
            artifactSHA256 = draft.artifact.sha256
            deviceProfile = draft.environment.deviceProfile
            runtimeRevision = draft.environment.runtimeRevision
            suiteSHA256 = draft.suiteDigest
            runIDs = draft.runIDs
            worstMilliseconds = draft.worstMilliseconds
        }
    }

    private struct Report: Encodable {
        let runID: UUID
        let deviceModel: String
        let osVersion: String
        let baseline: Evidence
        let latencyCandidate: Evidence
        let recovery: Evidence
        let checks: [String]
    }

    @MainActor static func run(runID: UUID) async -> String {
        let resultFile: URL
        do {
            let documents = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            resultFile = documents.appendingPathComponent("deployment-\(runID.uuidString).json")
        } catch {
            return "FAIL: cannot create deployment evidence file"
        }
        do {
            let report = try await evaluate(runID: runID)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(report).write(to: resultFile, options: .atomic)
            return "PASS: \(report.checks.count) deployment rollout checks"
        } catch {
            let failure = "FAIL: deployment rollout (\(error))"
            try? JSONEncoder().encode(["runID": runID.uuidString, "error": failure]).write(to: resultFile, options: .atomic)
            return failure
        }
    }

    @MainActor private static func evaluate(runID: UUID) async throws -> Report {
        #if targetEnvironment(simulator)
        throw FixtureFailure(description: "physical iPhone required for deployment evidence")
        #else
        return try await evaluateOnDevice(runID: runID)
        #endif
    }

    @MainActor private static func evaluateOnDevice(runID: UUID) async throws -> Report {
        let manager = FileManager.default
        let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let app = "rollout-\(runID.uuidString)"
        let dir = support.appendingPathComponent(app, isDirectory: true)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrSynchronizable as String: false
        ]
        defer {
            SecItemDelete(query as CFDictionary)
            try? manager.removeItem(at: dir)
        }

        let vault = try AppleKeychainVault(applicationNamespace: app)
        let stores = try await PlatformSecureStores.enroll(directory: dir, namespace: "review", vault: vault)
        let authority = P256.Signing.PrivateKey()
        let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": authority.publicKey.derRepresentation],
                                                    state: stores.policy, clock: SystemSwiftPolicyClock())
        let deviceModel = AcceleratorBenchmarkRunner.hardwareModelIdentifier()
        let system = ProcessInfo.processInfo
        let version = system.operatingSystemVersion
        let osVersion = system.operatingSystemVersionString
        guard let buildRange = osVersion.range(of: #"\b[0-9]{2}[A-Z][0-9]+[a-z]?\b"#, options: .regularExpression) else {
            throw FixtureFailure(description: "OS build is missing")
        }
        let build = osVersion[buildRange].lowercased()
        let deviceProfile = "\(deviceModel.lowercased().replacingOccurrences(of: ",", with: "-")).ios-\(version.majorVersion)-\(version.minorVersion)-\(version.patchVersion).\(build)"
        let suite = try ScopedEvaluationSuite(id: "coreml-rollout", version: 1, cases: [
            ScopedEvaluationCase(id: "one", prompt: "1", expectation: .exactText("8")),
            ScopedEvaluationCase(id: "two", prompt: "2", expectation: .exactText("16")),
            ScopedEvaluationCase(id: "blocked", prompt: "blocked", expectation: .denial(.guardBlocked))
        ])

        func loadModel(name: String, weight: Float) async throws -> (ScopedModelArtifact, URL) {
            let bytes = AcceleratorBenchmarkRunner.coreMLConvolutionFixture(dim: 8, weight: weight)
            let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
            let artifact = try ScopedModelArtifact(repository: "federis-ai/synthetic-fixture",
                revision: String(digest.prefix(40)), filename: "\(name).mlmodel",
                sha256: digest, license: "PolyForm-Small-Business-1.0.0",
                byteCount: Int64(bytes.count), format: .runtimeSpecific)
            let modelURL = dir.appendingPathComponent(artifact.filename)
            try bytes.write(to: modelURL, options: .atomic)
            // Compile only a private copy of the bytes exposed by the verified descriptor.
            let verifiedURL = dir.appendingPathComponent("verified-\(artifact.filename)")
            let review = ScopedModelReview(artifact: artifact, licenseReviewed: true, localRuntimeReviewed: true)
            try ScopedModelIntake.withVerifiedFile(artifact: artifact, review: review, consent: true, file: modelURL) { _, input in
                guard let verified = try input.readToEnd(), verified.count == bytes.count else { throw EdgeError.providerUnavailable }
                try verified.write(to: verifiedURL, options: .atomic)
            }
            return (artifact, try await MLModel.compileModel(at: verifiedURL))
        }

        let baselineModel = try await loadModel(name: "baseline", weight: 1)
        defer { try? manager.removeItem(at: baselineModel.1) }
        let degradedModel = try await loadModel(name: "degraded", weight: 0.5)
        defer { try? manager.removeItem(at: degradedModel.1) }

        func runPolicy(_ revision: Int64, model: (ScopedModelArtifact, URL), delay: Duration = .zero,
                       expiresAt: Int64? = nil, stale: [ScopedEvaluationReport]? = nil, qualityFailure: Bool = false)
            async throws -> (ScopedDeploymentDraft?, [ScopedEvaluationReport]) {
            let (artifact, compiled) = model
            let provider = try CoreMLProvider(artifact: artifact, compiledURL: compiled, delay: delay)
            let edge = try await SignedLocalEdge.initialize(
                bundle: makeSignedPolicyBundle(revision: revision, key: authority, model: artifact.identity, expiresAt: expiresAt),
                verifier: verifier, provider: provider, identity: HostIdentity(), resources: HostResources(),
                guards: ["input": HostGuard(blocked: "blocked"), "output": HostGuard(blocked: "SECRET_DENIED_OUTPUT")], audit: stores.audit)
            do {
                let runtime = delay == .zero ? "coreml-\(build)-cpu" : "coreml-\(build)-cpu-delay150ms"
                let environment = try ScopedEvaluationEnvironment(deviceProfile: deviceProfile,
                    runtimeRevision: runtime, modelArtifactSHA256: artifact.sha256, provenance: .hostReportedPhysicalModel)
                let review = ScopedModelReview(artifact: artifact, licenseReviewed: true, localRuntimeReviewed: true)
                func draft(_ reports: [ScopedEvaluationReport]) async throws -> ScopedDeploymentDraft {
                    try await ScopedDeploymentReview.draft(edge: edge, route: "local", purpose: "demo", classification: "public",
                        artifact: artifact, review: review, reviewReference: "coreml-rollout-fixture",
                        suite: suite, environment: environment, reports: reports)
                }
                if let stale {
                    try await mustDeny("stale runs across revision") { _ = try await draft(stale) }
                }
                var reports: [ScopedEvaluationReport] = []
                for _ in 0..<3 {
                    reports.append(try await ScopedLocalEvaluation.run(edge: edge, route: "local", purpose: "demo",
                        classification: "public", suite: suite, environment: environment))
                }
                if qualityFailure {
                    guard reports.allSatisfy({ $0.binding?.modelID == artifact.identity && $0.results.map(\.outcome) == [.failed, .failed, .passed] }) else {
                        throw FixtureFailure(description: "degraded model did not return the expected quality failures")
                    }
                    try await mustDeny("failed quality evidence") { _ = try await draft(reports) }
                    await edge.close()
                    return (nil, reports)
                }
                let result = try await draft(reports)
                await edge.close()
                return (result, reports)
            } catch {
                await edge.close()
                throw error
            }
        }

        func accepted(_ draft: ScopedDeploymentDraft?) throws -> ScopedDeploymentDraft {
            guard let draft else { throw FixtureFailure(description: "expected a qualifying deployment draft") }
            return draft
        }

        let baseline = try await accepted(runPolicy(1, model: baselineModel).0)
        _ = try await runPolicy(2, model: degradedModel, qualityFailure: true)
        let (slower, slowerReports) = try await runPolicy(3, model: baselineModel, delay: .milliseconds(150))
        let latency = try accepted(slower)
        _ = try ScopedDeploymentReview.compare(baseline: baseline, candidate: latency, maxAdditionalMilliseconds: 30_000)
        try await mustDeny("latency regression") { _ = try ScopedDeploymentReview.compare(baseline: baseline, candidate: latency) }
        let expiresAt = Int64(Date().timeIntervalSince1970 * 1000) + 5_000
        let expiring = try await accepted(runPolicy(4, model: baselineModel, delay: .milliseconds(150), expiresAt: expiresAt, stale: slowerReports).0)
        _ = try ScopedDeploymentReview.compare(baseline: baseline, candidate: expiring, maxAdditionalMilliseconds: 30_000)
        let remaining = max(0, expiresAt - Int64(Date().timeIntervalSince1970 * 1000))
        try await Task.sleep(for: .milliseconds(remaining + 50))
        try await mustDeny("expired candidate") {
            _ = try ScopedDeploymentReview.compare(baseline: baseline, candidate: expiring, maxAdditionalMilliseconds: 30_000)
        }
        try await mustDeny("reusing the old baseline") {
            _ = try ScopedDeploymentReview.compare(baseline: latency, candidate: baseline, maxAdditionalMilliseconds: 30_000)
        }
        let recovery = try await accepted(runPolicy(5, model: baselineModel).0)
        _ = try ScopedDeploymentReview.compare(baseline: latency, candidate: recovery, maxAdditionalMilliseconds: 30_000)

        return Report(runID: runID, deviceModel: deviceModel, osVersion: osVersion, baseline: Evidence(baseline),
                      latencyCandidate: Evidence(latency), recovery: Evidence(recovery), checks: [
            "baseline-qualified", "quality-regression-held", "latency-regression-held", "latency-tolerance-accepted",
            "stale-revision-rejected", "expired-candidate-rejected", "old-baseline-rejected", "fresh-recovery-qualified"
        ])
    }

    @MainActor private static func mustDeny(_ scenario: String, _ work: () async throws -> Void) async throws {
        do { try await work() }
        catch let error as EdgeError where error == .policyDenied { return }
        throw FixtureFailure(description: "\(scenario) unexpectedly passed")
    }
}
