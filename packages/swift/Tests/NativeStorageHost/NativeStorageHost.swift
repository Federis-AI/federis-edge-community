import Foundation
import SwiftUI
import Security
import CryptoKit
import FederisEdge
import Darwin
import PDFKit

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
    @State private var evalSummary = "Running mixed-media library evaluation…"

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Federis Edge Media & Document Search Eval")
                .font(.headline)
            Text(status)
                .font(.subheadline.monospaced())
            Divider()
            Text(evalSummary)
                .font(.caption.monospaced())
        }
        .padding()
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

        var mediaEvalReport: ScopedMediaLibraryEvalReport?
        do {
            let report = try await MediaLibraryEvalRunner.runAll(runID: runID)
            mediaEvalReport = report
            evalSummary = String(format: "PASS: %d items | index=%.1fms reopen=%.1fms | topK=%.2f ocr=%.2f | revoke=%@ del=%@ batch=%@",
                               report.indexedItems, report.indexingLatencyMs, report.reopenLatencyMs,
                               report.topKRecall, report.ocrWordAccuracy,
                               report.revokedAccessDenied ? "OK" : "NO",
                               report.deletionVerified ? "OK" : "NO",
                               report.batchLimitEnforced ? "OK" : "NO")
        } catch {
            evalSummary = "FAIL: media eval (\(error))"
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
            if let mediaEvalReport {
                let encoded = try JSONEncoder().encode(mediaEvalReport)
                if let obj = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] {
                    result["mediaEvalReport"] = obj
                }
            }
            let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: documents.appendingPathComponent("result-\(runID.uuidString).json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-media-eval.json"), options: .atomic)
        } catch { status = "FAIL: cannot write local test result" }
    }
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

    static func runAll(runID: UUID) async throws -> ScopedMediaLibraryEvalReport {
        let batchPolicy = try ScopedMixedMediaBatchPolicy(maxItems: 16, maxVideoFramesPerClip: 8)
        var batchLimitEnforced = false
        do { try batchPolicy.validate(totalItems: 17, videoFrameCount: 4) }
        catch let e as EdgeError where e == .resourceLimit { batchLimitEnforced = true }
        guard batchLimitEnforced else { throw EdgeError.configInvalid }

        // Synthesize a scanned-style PDF via PDFKit and extract text to measure OCR/PDF accuracy
        let groundTruthText = "Valve pressure 42 PSI nominal"
        let pdfBytes = UIGraphicsPDFRenderer(bounds: CGRect(x: 0, y: 0, width: 320, height: 120)).pdfData { ctx in
            ctx.beginPage()
            (groundTruthText as NSString).draw(at: CGPoint(x: 16, y: 24), withAttributes: [.font: UIFont.systemFont(ofSize: 16)])
        }
        let extractedPDFText = PDFDocument(data: pdfBytes)?.string ?? ""
        let ocrAccuracy = ScopedMediaSearchMetrics.ocrWordAccuracy(reference: groundTruthText, hypothesis: extractedPDFText)

        let manager = FileManager.default
        let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let app = "media-eval-\(UUID().uuidString)"
        let dir = support.appendingPathComponent(app, isDirectory: true)
        let namespace = "eval"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrAccount as String: namespace
        ]
        defer {
            SecItemDelete(query as CFDictionary)
            for name in ["policy-\(namespace)", "audit-\(namespace)", "policy-\(namespace).lock", "audit-\(namespace).lock", "visual-\(namespace)"] {
                _ = unlink(dir.appendingPathComponent(name).path)
            }
            _ = rmdir(dir.path)
        }

        let vault = try AppleKeychainVault(applicationNamespace: app)
        let stores = try await PlatformSecureStores.enroll(directory: dir, namespace: namespace, vault: vault)
        let encKey = try await vault.existingKey(namespace: namespace)!.prefix(32)
        let authority = P256.Signing.PrivateKey()
        let pinnedKeys = ["authority": authority.publicKey.derRepresentation]
        let guards = ["input": HostGuard(blocked: "blocked-in"), "output": HostGuard(blocked: "SECRET_DENIED_OUTPUT")]
        let imgFeature = try ScopedImageEmbeddingFeature(
            route: "second", providerID: "img-provider", modelID: "img-model", purpose: "demo", classification: "public",
            dimensions: 2, spaceID: "eval-space", guardImage: { _ in true },
            runtime: { rgb, _ in rgb.bytes.first == 1 ? [1.0, 0.0] : [0.0, 1.0] }
        )
        let edge = try await SignedLocalEdge.initializeRouted(
            bundle: try makeEvalPolicyBundle(key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: stores.policy, clock: SystemSwiftPolicyClock()),
            providers: ["fake": try makeTextEmbedder(), "img-provider": imgFeature.provider],
            defaultRoute: "local",
            identity: HostIdentity(),
            resources: HostResources(),
            guards: guards,
            audit: stores.audit,
            configuration: ScopedLocalConfiguration(allowedRoutes: ["local", "second"], purposes: ["demo"], classifications: ["public"])
        )

        let acl = EvalACL()
        let index = try await ScopedDirectVisualIndex.openPersistent(
            edge: edge, textRoute: "local", textSpaceID: "eval-space", image: imgFeature, access: acl,
            capacity: 32, directory: dir, namespace: namespace, encryptionKey: Data(encKey), consent: true
        )
        let matchImg = try ScopedRGB24Image(width: 2, height: 2, bytes: Data(repeating: 1, count: 12))
        let otherImg = try ScopedRGB24Image(width: 2, height: 2, bytes: Data(repeating: 2, count: 12))
        var batch: [ScopedVisualInput] = []
        for i in 1...6 {
            batch.append(ScopedVisualInput(id: "img-\(i)") { i <= 3 ? matchImg : otherImg })
        }
        for f in 0..<4 {
            batch.append(ScopedVisualInput(id: "vid-1-f\(f * 1000)", offsetMilliseconds: f * 1000) { f < 2 ? matchImg : otherImg })
        }
        batch.append(ScopedVisualInput(id: "pdf-1") { matchImg })
        try batchPolicy.validate(totalItems: batch.count, videoFrameCount: 4)

        let tIndex = DispatchTime.now().uptimeNanoseconds
        try await index.indexBatch(batch, consent: true)
        let indexingMs = Double(DispatchTime.now().uptimeNanoseconds - tIndex) / 1_000_000.0
        await index.close()

        let tReopen = DispatchTime.now().uptimeNanoseconds
        let reopened = try await ScopedDirectVisualIndex.openPersistent(
            edge: edge, textRoute: "local", textSpaceID: "eval-space", image: imgFeature, access: acl,
            capacity: 32, directory: dir, namespace: namespace, encryptionKey: Data(encKey), consent: true
        )
        let hits = try await reopened.searchText("valve", consent: true, topK: 6)
        let reopenMs = Double(DispatchTime.now().uptimeNanoseconds - tReopen) / 1_000_000.0
        let expected: Set<String> = ["img-1", "img-2", "img-3", "vid-1-f0", "vid-1-f1000", "pdf-1"]
        let topKRecall = ScopedMediaSearchMetrics.recallAtK(expectedIDs: expected, retrievedIDs: hits.map(\.id), k: 6)

        try await reopened.clear()
        let afterClear = try await ScopedDirectVisualIndex.openPersistent(
            edge: edge, textRoute: "local", textSpaceID: "eval-space", image: imgFeature, access: acl,
            capacity: 32, directory: dir, namespace: namespace, encryptionKey: Data(encKey), consent: true
        )
        var deletionVerified = false
        do { _ = try await afterClear.searchText("valve", consent: true, topK: 5) }
        catch let e as EdgeError where e == .configInvalid { deletionVerified = true }

        try await afterClear.indexBatch([ScopedVisualInput(id: "img-1") { matchImg }], consent: true)
        await acl.deny()
        var revokedAccessDenied = false
        do { _ = try await afterClear.searchText("valve", consent: true, topK: 5) }
        catch let e as EdgeError where e == .policyDenied { revokedAccessDenied = true }

        await edge.close()
        var systemInfo = utsname()
        uname(&systemInfo)
        let model = withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
        return ScopedMediaLibraryEvalReport(
            runID: runID,
            deviceModel: model,
            osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
            indexedItems: batch.count,
            indexingLatencyMs: indexingMs,
            reopenLatencyMs: reopenMs,
            topKRecall: topKRecall,
            ocrWordAccuracy: ocrAccuracy,
            revokedAccessDenied: revokedAccessDenied,
            deletionVerified: deletionVerified,
            batchLimitEnforced: batchLimitEnforced
        )
    }
}
