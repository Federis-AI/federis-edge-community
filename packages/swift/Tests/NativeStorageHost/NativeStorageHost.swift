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
    @State private var assistantSummary = "Running iOS assistant & opt-in memory checks…"

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Federis Edge Assistant & Memory Verification")
                .font(.headline)
            Text(status)
                .font(.subheadline.monospaced())
            Divider()
            Text(assistantSummary)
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

        var assistantReport: [String: Any]?
        do {
            let report = try await AssistantMemoryRunner.runAll(runID: runID)
            assistantReport = report
            assistantSummary = "PASS: typed+sequential tools OK, denied/cancel OK, memory persist/clear OK, cloud routing blocked (\(report["deviceModel"] ?? ""))"
        } catch {
            assistantSummary = "FAIL: assistant/memory (\(error))"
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
            if let assistantReport {
                result["assistantReport"] = assistantReport
            }
            let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: documents.appendingPathComponent("result-\(runID.uuidString).json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-assistant.json"), options: .atomic)
        } catch { status = "FAIL: cannot write local test result" }
    }
}

private enum AssistantMemoryRunner {
    private actor ToolProbe {
        var calls = 0
        func invoke(_ call: ScopedToolCall) -> String {
            calls += 1
            return "47 apples"
        }
    }

    private actor SequenceProvider: ScopedLocalProvider {
        nonisolated let id = "fake", model = "fixture-model"
        private var replies: [String]
        private let delayNs: UInt64
        init(_ replies: [String], delayNs: UInt64 = 0) {
            self.replies = replies
            self.delayNs = delayNs
        }
        func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
            if delayNs > 0 { try await Task.sleep(nanoseconds: delayNs) }
            guard !replies.isEmpty else { throw EdgeError.providerUnavailable }
            return ScopedResponse(text: replies.removeFirst(), outputTokens: 4, provider: id, model: model)
        }
    }

    static func runAll(runID: UUID) async throws -> [String: Any] {
        let manager = FileManager.default
        let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let app = "assistant-\(UUID().uuidString)"
        let dir = support.appendingPathComponent(app, isDirectory: true)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.federis.edge.\(app)",
            kSecAttrAccount as String: "mem"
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
        ) { args in await probe.invoke(args) }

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
        let encKey = Data((try await vault.existingKey(namespace: "memkey")!).prefix(32))
        let memory = try ScopedConversationMemory(directory: dir, namespace: "mem", purpose: "demo", classification: "public", encryptionKey: encKey)
        var memoryConsentDenied = false
        do { _ = try await memory.count(consent: false) }
        catch let e as EdgeError where e == .policyDenied { memoryConsentDenied = true }
        let memRes = try await assistant.chatRemembered(prompt: "remember stock", memory: memory, consent: true, tools: [tool], authorize: { _, _ in true }, maxToolCalls: 2)
        guard memRes.text == "47 apples", await probe.calls == 3 else { throw EdgeError.configInvalid }
        let reopenedMem = try ScopedConversationMemory(directory: dir, namespace: "mem", purpose: "demo", classification: "public", encryptionKey: encKey)
        let countBeforeClear = try await reopenedMem.count(consent: true)
        try await reopenedMem.clear()
        let reopenedAfterClear = try ScopedConversationMemory(directory: dir, namespace: "mem", purpose: "demo", classification: "public", encryptionKey: encKey)
        let countAfterClear = try await reopenedAfterClear.count(consent: true)
        guard memoryConsentDenied, countBeforeClear == 1, countAfterClear == 0 else { throw EdgeError.auditUnavailable }

        // 3. No automatic cloud routing
        var cloudRoutingBlocked = false
        do { _ = try await edge1.generate("hello", purpose: "demo", classification: "public", route: "cloud") }
        catch let e as EdgeError where e == .policyDenied || e == .networkForbidden { cloudRoutingBlocked = true }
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
        let cancelEdge = try await SignedLocalEdge.initialize(
            bundle: try makeSignedPolicyBundle(revision: 1, key: authority),
            verifier: try SwiftSignedPolicyVerifier(pinnedKeys: pinnedKeys, state: stores3.policy, clock: SystemSwiftPolicyClock()),
            provider: SequenceProvider([call1], delayNs: 500_000_000), identity: HostIdentity(), resources: HostResources(), guards: guards, audit: stores3.audit
        )
        let cancelAssistant = ScopedLocalAssistant(edge: cancelEdge, route: "local", purpose: "demo", classification: "public")
        let task = Task { try await cancelAssistant.chat(prompt: "stock", tools: [tool], authorize: { _, _ in true }) }
        try await Task.sleep(for: .milliseconds(30))
        task.cancel()
        var boundedCancellation = false
        do { _ = try await task.value }
        catch is CancellationError { boundedCancellation = true }
        catch let e as EdgeError where e == .cancelled { boundedCancellation = true }
        await cancelEdge.close()

        guard cloudRoutingBlocked, deniedToolBlocked, boundedCancellation else { throw EdgeError.policyDenied }
        var systemInfo = utsname()
        uname(&systemInfo)
        let model = withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
        return [
            "runID": runID.uuidString,
            "deviceModel": model,
            "osVersion": ProcessInfo.processInfo.operatingSystemVersionString,
            "sequentialToolCalls": 2,
            "sequentialLatencyMs": sequentialMs,
            "deniedToolBlocked": deniedToolBlocked,
            "boundedCancellation": boundedCancellation,
            "memoryConsentDenied": memoryConsentDenied,
            "memoryCountBeforeClear": countBeforeClear,
            "memoryCountAfterClear": countAfterClear,
            "cloudRoutingBlocked": cloudRoutingBlocked
        ]
    }
}
