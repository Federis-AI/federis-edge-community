import Foundation
import SwiftUI
import Security
import CryptoKit
import FederisEdge
import Darwin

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
    var body: some View { Text(status).padding().task { await run() } }
    @MainActor private func run() async {
        guard let index = CommandLine.arguments.firstIndex(of: "--run-id"), index + 1 < CommandLine.arguments.count,
              let runID = UUID(uuidString: CommandLine.arguments[index + 1]) else { status = "Missing run ID"; return }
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
        do {
            let documents = try manager.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let result: [String: Any] = [
                "runID": runID.uuidString,
                "status": status,
                "checks": checks,
                "deviceChecks": deviceChecks,
                "fileProtection": observedFileProtection
            ]
            try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys]).write(to: documents.appendingPathComponent("result-\(runID.uuidString).json"), options: .atomic)
        } catch { status = "FAIL: cannot write local test result" }
    }
}
