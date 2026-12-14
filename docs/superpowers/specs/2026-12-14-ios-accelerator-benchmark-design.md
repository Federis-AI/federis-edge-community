# iOS Physical GPU & NPU Governed Inference Benchmark (Issue #5)

**Date:** 2026-12-14  
**Target:** Physical iPhone 13 Pro Max (`00008110-001955200CD3801E`) via `NativeStorageHost`  
**Approach:** Approach A — Extend `FederisEdge` with zero-dependency accelerator admission/telemetry types and run a repeatable governed benchmark suite in `NativeStorageHost`.

## Intent & Goals
Establish which device and host-adapter combinations execute on the requested accelerator on physical iOS hardware, while enforcing `FederisEdge` governance:
- Validate route admission with a separately provisioned runtime and reviewed `ScopedModelArtifact` + `ScopedModelReview`.
- Corroborate the actual accelerator used with platform telemetry (`MTLCommandBuffer` GPU timestamps & `MTLDevice` allocation for GPU; `MLComputePlan` / `MLModel` compute-unit inspection for NPU/ANE; CPU timing for CPU).
- Compare CPU, GPU, and NPU latency, memory (`phys_footprint` / `os_proc_available_memory()` / `MTLDevice.currentAllocatedSize`), and thermal state (`ProcessInfo.thermalState`) under a repeatable matrix workload.
- Record unsupported backends (e.g., `vulkan`, `nnapi`, unprovisioned runtime, unreviewed artifact) and fallback behavior explicitly.

## Non-Goals
- No external dependencies or binary model weights committed to the repository (compliant with `scripts/verify_preview_source.py`).
- No Android physical-device changes in this pass (Android already has `AndroidAcceleratorDiagnostics` and `GgufBenchmark`; only emulator is attached).

## Architecture & Changes
1. **`packages/swift/Sources/FederisEdge/AcceleratorBenchmark.swift`**
   - Define `ScopedAccelerator: String, Sendable, Codable` (`cpu`, `gpu`, `npu`, `vulkan`, `nnapi`).
   - Define `ScopedAcceleratorAdmission` to validate route admission against `ScopedModelReview` (requires `licenseReviewed && localRuntimeReviewed`), `ScopedRuntimeProvisioning` (separately provisioned runtime ID + revision), and supported backends—explicitly failing closed or recording fallback reason for unsupported backends.
   - Define `ScopedAcceleratorTelemetry` (`requestedBackend`, `actualBackend`, `corroboratedBy`, `wallLatencyMs`, `acceleratorKernelMs`, `memoryFootprintBytes`, `availableMemoryBytes`, `gpuAllocatedBytes`, `thermalStateBefore`, `thermalStateAfter`, `fallbackReason`).
   - Define `ScopedAcceleratorBenchmarkReport` (`deviceModel`, `osVersion`, `runID`, `results`).
2. **`packages/swift/Tests/NativeStorageHost/NativeStorageHost.swift`**
   - Add a repeatable governed benchmark runner (invoked alongside or via `--benchmark` / default run) executing a fixed matrix-multiplication workload (e.g., 512x512 FP32, 20 iterations + warmup) through `SignedLocalEdge`:
     - **CPU:** `Accelerate` (`cblas_sgemm`)
     - **GPU:** `Metal` / `MetalPerformanceShaders` (`MPSMatrixMultiplication`) with `MTLCommandBuffer.gpuStartTime` / `gpuEndTime` and `MTLDevice.currentAllocatedSize`
     - **NPU (ANE):** `CoreML` (`MLModel` + `MLComputePlan` on iOS 17.4+) using a minimal runtime-generated `.mlmodel` / compiled model, or explicit fallback telemetry if ANE is not engaged for the op
     - **Unsupported backends:** Probe `vulkan` and `nnapi` on iOS, plus an unprovisioned/unreviewed route, verifying explicit denial/fallback recording.
   - Preserve all existing `NativeStorageHost` checks so `scripts/verify_ios_native_storage_host.sh` continues to pass unchanged.
3. **Tests & Verification**
   - Add unit tests in `packages/swift/Tests/FederisEdgeTests/` for `ScopedAcceleratorAdmission` and telemetry/fallback recording.
   - Run `swift test` / `swift run FederisEdgeTests tests/fixtures/governance.tsv`, `scripts/verify_ios_native_storage_host.sh`, and deploy & run on the physical iPhone 13 Pro Max (`xcrun devicectl`).
   - Record observed physical-device results in a report/doc and refresh `preview-source-manifest.json`.
