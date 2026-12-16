import Foundation
import Darwin

public enum ScopedAccelerator: String, Sendable, Codable, CaseIterable {
    case cpu
    case gpu
    case npu
    case vulkan
    case nnapi
}

public enum ScopedThermalState: String, Sendable, Codable {
    case nominal
    case fair
    case serious
    case critical
    case unknown

    public init(_ state: ProcessInfo.ThermalState) {
        switch state {
        case .nominal: self = .nominal
        case .fair: self = .fair
        case .serious: self = .serious
        case .critical: self = .critical
        @unknown default: self = .unknown
        }
    }
}

/// Separately provisioned host inference runtime metadata for accelerator admission.
public struct ScopedRuntimeProvisioning: Sendable, Equatable, Codable {
    public let runtimeID: String
    public let runtimeRevision: String
    public let provisioned: Bool
    public let supportedBackends: Set<ScopedAccelerator>

    public init(runtimeID: String, runtimeRevision: String, provisioned: Bool = true, supportedBackends: Set<ScopedAccelerator>) throws {
        guard edgeID(runtimeID), edgeID(runtimeRevision), !supportedBackends.isEmpty else {
            throw EdgeError.configInvalid
        }
        self.runtimeID = runtimeID
        self.runtimeRevision = runtimeRevision
        self.provisioned = provisioned
        self.supportedBackends = supportedBackends
    }
}

public struct ScopedAcceleratorAdmissionDecision: Sendable, Equatable {
    public let admitted: Bool
    public let backend: ScopedAccelerator?
    public let denialReason: EdgeError?
    public let fallbackBackend: ScopedAccelerator?
    public let note: String
}

/// Validates route admission against a separately provisioned runtime and a reviewed model artifact.
public enum ScopedAcceleratorAdmission {
    public static func assess(
        routeID: String,
        requestedBackend: ScopedAccelerator,
        review: ScopedModelReview,
        runtime: ScopedRuntimeProvisioning,
        fallbackBackend: ScopedAccelerator? = nil
    ) throws -> ScopedAcceleratorAdmissionDecision {
        guard edgeID(routeID) else { throw EdgeError.configInvalid }
        guard review.licenseReviewed && review.localRuntimeReviewed else {
            return ScopedAcceleratorAdmissionDecision(
                admitted: false,
                backend: nil,
                denialReason: .policyDenied,
                fallbackBackend: nil,
                note: "Model artifact license or local runtime review is incomplete"
            )
        }
        guard runtime.provisioned else {
            return ScopedAcceleratorAdmissionDecision(
                admitted: false,
                backend: nil,
                denialReason: .providerUnavailable,
                fallbackBackend: nil,
                note: "Runtime \(runtime.runtimeID) is not separately provisioned"
            )
        }
        guard runtime.supportedBackends.contains(requestedBackend) else {
            let validFallback = fallbackBackend.flatMap { runtime.supportedBackends.contains($0) ? $0 : nil }
            return ScopedAcceleratorAdmissionDecision(
                admitted: false,
                backend: nil,
                denialReason: .providerUnavailable,
                fallbackBackend: validFallback,
                note: "Backend \(requestedBackend.rawValue) is unsupported by \(runtime.runtimeID)"
            )
        }
        return ScopedAcceleratorAdmissionDecision(
            admitted: true,
            backend: requestedBackend,
            denialReason: nil,
            fallbackBackend: nil,
            note: "Admitted \(requestedBackend.rawValue) on \(runtime.runtimeID)"
        )
    }

    /// Fail-closed admission check for governed execution.
    public static func requireAdmitted(
        routeID: String,
        requestedBackend: ScopedAccelerator,
        review: ScopedModelReview,
        runtime: ScopedRuntimeProvisioning
    ) throws -> ScopedAccelerator {
        let decision = try assess(routeID: routeID, requestedBackend: requestedBackend, review: review, runtime: runtime)
        if decision.admitted, let backend = decision.backend {
            return backend
        }
        throw decision.denialReason ?? EdgeError.providerUnavailable
    }
}

public struct ScopedAcceleratorTelemetry: Sendable, Codable, Equatable {
    public let routeID: String
    public let runtimeID: String
    public let runtimeRevision: String
    public let modelSHA256: String
    public let requestedBackend: ScopedAccelerator
    public let actualBackend: ScopedAccelerator?
    public let admitted: Bool
    public let corroboratedBy: String
    public let iterations: Int
    public let wallMedianMs: Double
    public let wallP95Ms: Double
    public let acceleratorKernelMedianMs: Double?
    public let memoryFootprintBytes: UInt64
    public let availableMemoryBytes: UInt64
    public let gpuAllocatedBytes: UInt64?
    public let thermalStateBefore: ScopedThermalState
    public let thermalStateAfter: ScopedThermalState
    public let fallbackReason: String?

    public init(
        routeID: String,
        runtimeID: String,
        runtimeRevision: String,
        modelSHA256: String,
        requestedBackend: ScopedAccelerator,
        actualBackend: ScopedAccelerator?,
        admitted: Bool,
        corroboratedBy: String,
        iterations: Int,
        wallMedianMs: Double,
        wallP95Ms: Double,
        acceleratorKernelMedianMs: Double?,
        memoryFootprintBytes: UInt64,
        availableMemoryBytes: UInt64,
        gpuAllocatedBytes: UInt64?,
        thermalStateBefore: ScopedThermalState,
        thermalStateAfter: ScopedThermalState,
        fallbackReason: String?
    ) {
        self.routeID = routeID
        self.runtimeID = runtimeID
        self.runtimeRevision = runtimeRevision
        self.modelSHA256 = modelSHA256
        self.requestedBackend = requestedBackend
        self.actualBackend = actualBackend
        self.admitted = admitted
        self.corroboratedBy = corroboratedBy
        self.iterations = iterations
        self.wallMedianMs = wallMedianMs
        self.wallP95Ms = wallP95Ms
        self.acceleratorKernelMedianMs = acceleratorKernelMedianMs
        self.memoryFootprintBytes = memoryFootprintBytes
        self.availableMemoryBytes = availableMemoryBytes
        self.gpuAllocatedBytes = gpuAllocatedBytes
        self.thermalStateBefore = thermalStateBefore
        self.thermalStateAfter = thermalStateAfter
        self.fallbackReason = fallbackReason
    }
}

public struct ScopedAcceleratorBenchmarkReport: Sendable, Codable, Equatable {
    public let runID: UUID
    public let deviceModel: String
    public let osVersion: String
    public let workload: String
    public let results: [ScopedAcceleratorTelemetry]

    public init(runID: UUID, deviceModel: String, osVersion: String, workload: String, results: [ScopedAcceleratorTelemetry]) {
        self.runID = runID
        self.deviceModel = deviceModel
        self.osVersion = osVersion
        self.workload = workload
        self.results = results
    }
}

public enum ScopedProcessTelemetry {
    public static func currentMemoryFootprintBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? UInt64(info.phys_footprint) : 0
    }

    public static func currentAvailableMemoryBytes() -> UInt64 {
        #if os(iOS) || os(tvOS) || os(watchOS)
        return UInt64(os_proc_available_memory())
        #else
        return ProcessInfo.processInfo.physicalMemory
        #endif
    }

    public static func percentile(_ sortedValues: [Double], _ p: Double) -> Double {
        guard !sortedValues.isEmpty else { return 0 }
        let idx = min(sortedValues.count - 1, max(0, Int(ceil(Double(sortedValues.count) * p)) - 1))
        return sortedValues[idx]
    }
}
