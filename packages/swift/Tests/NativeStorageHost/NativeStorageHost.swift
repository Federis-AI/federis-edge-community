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
            let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: documents.appendingPathComponent("result-\(runID.uuidString).json"), options: .atomic)
            try data.write(to: documents.appendingPathComponent("latest-benchmark.json"), options: .atomic)
        } catch { status = "FAIL: cannot write local test result" }
    }
}

private enum AcceleratorBenchmarkRunner {
    static let matrixDim = 512
    static let warmupIterations = 3
    static let measuredIterations = 20

    private final class SendableBox<T>: @unchecked Sendable {
        let value: T
        init(_ value: T) { self.value = value }
    }

    private final class WorkloadState: @unchecked Sendable {
        var lastKernelMs: Double?
        var lastGpuAllocatedBytes: UInt64?
        var lastCorroboration: String = ""
        var actualBackend: ScopedAccelerator = .cpu
        var fallbackReason: String?
    }

    private struct WorkloadProvider: ScopedLocalProvider {
        let id = "fake", model = "fixture-model"
        let execute: @Sendable () throws -> Void
        func generate(_ input: String, limits: ScopedLimits) async throws -> ScopedResponse {
            try execute()
            return ScopedResponse(text: "approved-synthetic-output", outputTokens: 1, provider: id, model: model)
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
        let state = WorkloadState()
        let runner = try await makeWorkloadRunner(for: requested, state: state)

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
            provider: WorkloadProvider(execute: runner),
            identity: HostIdentity(),
            resources: HostResources(),
            guards: guards,
            audit: stores.audit
        )

        for _ in 0..<warmupIterations {
            _ = try await edge.generate("warmup", purpose: "demo", classification: "public")
        }

        let thermalBefore = ScopedThermalState(ProcessInfo.processInfo.thermalState)
        var wallSamples: [Double] = []
        var kernelSamples: [Double] = []
        for _ in 0..<measuredIterations {
            state.lastKernelMs = nil
            let start = DispatchTime.now().uptimeNanoseconds
            _ = try await edge.generate("benchmark", purpose: "demo", classification: "public")
            let end = DispatchTime.now().uptimeNanoseconds
            wallSamples.append(Double(end - start) / 1_000_000.0)
            if let k = state.lastKernelMs { kernelSamples.append(k) }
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
            actualBackend: state.actualBackend,
            admitted: true,
            corroboratedBy: state.lastCorroboration,
            iterations: measuredIterations,
            wallMedianMs: ScopedProcessTelemetry.percentile(sortedWall, 0.5),
            wallP95Ms: ScopedProcessTelemetry.percentile(sortedWall, 0.95),
            acceleratorKernelMedianMs: sortedKernel.isEmpty ? nil : ScopedProcessTelemetry.percentile(sortedKernel, 0.5),
            memoryFootprintBytes: ScopedProcessTelemetry.currentMemoryFootprintBytes(),
            availableMemoryBytes: ScopedProcessTelemetry.currentAvailableMemoryBytes(),
            gpuAllocatedBytes: state.lastGpuAllocatedBytes,
            thermalStateBefore: thermalBefore,
            thermalStateAfter: thermalAfter,
            fallbackReason: state.fallbackReason
        )
    }

    private static func makeWorkloadRunner(for backend: ScopedAccelerator, state: WorkloadState) async throws -> @Sendable () throws -> Void {
        let n = matrixDim
        let count = n * n
        switch backend {
        case .cpu:
            let a = [Float](repeating: 0.01, count: count)
            let b = [Float](repeating: 0.02, count: count)
            let cBox = SendableBox(UnsafeMutablePointer<Float>.allocate(capacity: count))
            cBox.value.initialize(repeating: 0, count: count)
            state.actualBackend = .cpu
            state.lastCorroboration = "Accelerate.cblas_sgemm"
            return {
                a.withUnsafeBufferPointer { aPtr in
                    b.withUnsafeBufferPointer { bPtr in
                        cblas_sgemm(
                            CblasRowMajor, CblasNoTrans, CblasNoTrans,
                            Int32(n), Int32(n), Int32(n),
                            1.0, aPtr.baseAddress!, Int32(n),
                            bPtr.baseAddress!, Int32(n),
                            0.0, cBox.value, Int32(n)
                        )
                    }
                }
            }
        case .gpu:
            guard let device = MTLCreateSystemDefaultDevice(),
                  let queue = device.makeCommandQueue() else {
                state.actualBackend = .cpu
                state.lastCorroboration = "metal-unavailable-fallback"
                state.fallbackReason = "MTLCreateSystemDefaultDevice returned nil"
                return {}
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
            state.actualBackend = .gpu
            state.lastCorroboration = "MTLCommandBuffer.gpuStartTime/gpuEndTime+\(device.name)"
            return {
                let (device, queue, mul, matA, matB, matC) = gpuBox.value
                guard let cmd = queue.makeCommandBuffer() else { throw EdgeError.providerUnavailable }
                mul.encode(commandBuffer: cmd, leftMatrix: matA, rightMatrix: matB, resultMatrix: matC)
                cmd.commit()
                cmd.waitUntilCompleted()
                if cmd.gpuEndTime > cmd.gpuStartTime {
                    state.lastKernelMs = (cmd.gpuEndTime - cmd.gpuStartTime) * 1000.0
                }
                state.lastGpuAllocatedBytes = UInt64(device.currentAllocatedSize)
            }
        case .npu:
            let modelURL = FileManager.default.temporaryDirectory.appendingPathComponent("federis_ane_probe_\(UUID().uuidString).mlmodel")
            let spec = makeMinimalCoreMLInnerProductModelData(dim: n)
            try spec.write(to: modelURL, options: .atomic)
            let compiledURL = try await MLModel.compileModel(at: modelURL)
            try? FileManager.default.removeItem(at: modelURL)
            let config = MLModelConfiguration()
            config.computeUnits = .cpuAndNeuralEngine
            let mlModel = try MLModel(contentsOf: compiledURL, configuration: config)
            let inputArray = try MLMultiArray(shape: [NSNumber(value: n)], dataType: .float32)
            let features = try MLDictionaryFeatureProvider(dictionary: ["x": MLFeatureValue(multiArray: inputArray)])

            var planCorroboration = "CoreML.MLModel(cpuAndNeuralEngine)"
            var resolvedBackend: ScopedAccelerator = .npu
            var fallback: String? = nil
            if #available(iOS 17.4, macOS 14.4, *) {
                if let plan = try? await MLComputePlan.load(contentsOf: compiledURL, configuration: config),
                   case .neuralNetwork(let nn) = plan.modelStructure,
                   let firstLayer = nn.layers.first {
                    let usage = plan.deviceUsage(for: firstLayer)
                    switch usage?.preferred {
                    case .neuralEngine:
                        resolvedBackend = .npu
                        planCorroboration = "MLComputePlan.preferred=neuralEngine"
                    case .gpu:
                        resolvedBackend = .gpu
                        planCorroboration = "MLComputePlan.preferred=gpu"
                        fallback = "CoreML scheduled on GPU instead of ANE"
                    case .cpu:
                        resolvedBackend = .cpu
                        planCorroboration = "MLComputePlan.preferred=cpu"
                        fallback = "CoreML fell back to CPU for op"
                    default:
                        planCorroboration = "MLComputePlan.preferred=unknown"
                    }
                }
            }
            state.actualBackend = resolvedBackend
            state.lastCorroboration = planCorroboration
            state.fallbackReason = fallback
            let mlBox = SendableBox((mlModel, features))
            return {
                let (model, input) = mlBox.value
                _ = try model.prediction(from: input)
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

    /// Builds a minimal CoreML specificationVersion=1 NeuralNetwork InnerProduct model (N -> N float32) in-memory.
    private static func makeMinimalCoreMLInnerProductModelData(dim: Int) -> Data {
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
        // ArrayFeatureType: shape=[dim], dataType=FLOAT32=65568
        var arrType = Data()
        arrType.append(varintField(1, UInt64(dim)))
        arrType.append(varintField(2, 65568))
        let featType = bytesField(5, arrType)
        func featureDesc(_ name: String) -> Data {
            var f = strField(1, name); f.append(bytesField(3, featType)); return f
        }
        var desc = Data()
        desc.append(bytesField(1, featureDesc("x")))
        desc.append(bytesField(10, featureDesc("y")))

        // InnerProductLayerParams = field 130 of NeuralNetworkLayer
        var wp = Data()
        let floats = [Float](repeating: 0.001, count: dim * dim)
        let floatBytes = floats.withUnsafeBytes { Data($0) }
        wp.append(bytesField(1, floatBytes))
        var ip = Data()
        ip.append(varintField(1, UInt64(dim)))
        ip.append(varintField(2, UInt64(dim)))
        ip.append(bytesField(10, wp))

        var layer = Data()
        layer.append(strField(1, "ip0"))
        layer.append(strField(2, "x"))
        layer.append(strField(3, "y"))
        layer.append(bytesField(130, ip))
        let nn = bytesField(1, layer)

        var model = Data()
        model.append(varintField(1, 1))
        model.append(bytesField(2, desc))
        model.append(bytesField(500, nn))
        return model
    }
}
