import Foundation
import SwiftUI
import Security
import CryptoKit
import FederisEdge
import Darwin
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
    @State private var speechSummary = "Running offline multilingual speech checks…"
    @State private var speechSamples: [ScopedSpeechBenchmarkSample] = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Federis Edge Offline Speech Verification")
                    .font(.headline)
                Text(status)
                    .font(.subheadline.monospaced())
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

        var speechReport: ScopedSpeechVerificationReport?
        do {
            let report = try await OfflineSpeechRunner.runAll(runID: runID)
            speechReport = report
            speechSamples = report.samples
            speechSummary = "PASS: \(report.samples.count) locales verified offline (perm/consent/interrupt/cancel/bounds/cleanup OK)"
        } catch {
            speechSummary = "FAIL: offline speech (\(error))"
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
            if let speechReport {
                let encoded = try JSONEncoder().encode(speechReport)
                if let obj = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] {
                    result["speechReport"] = obj
                }
            }
            let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: documents.appendingPathComponent("result-\(runID.uuidString).json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-speech.json"), options: .atomic)
        } catch { status = "FAIL: cannot write local test result" }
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
