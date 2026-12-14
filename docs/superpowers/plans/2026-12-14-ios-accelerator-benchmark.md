# iOS Physical GPU & NPU Governed Inference Benchmark Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement governed CPU, Metal GPU, CoreML NPU/ANE, and unsupported-backend benchmarking with platform telemetry for Federis Edge on physical iOS devices (Issue #5).

**Architecture:** Add a zero-dependency `AcceleratorBenchmark.swift` module to `FederisEdge` that enforces route admission (`ScopedModelReview` + `ScopedRuntimeProvisioning` + supported backend check), captures structured telemetry (`ScopedAcceleratorTelemetry`), and records unsupported/fallback behavior explicitly. Extend `NativeStorageHost.swift` with a repeatable 512x512 FP32 matrix workload routed through `SignedLocalEdge` across CPU (`Accelerate`), GPU (`Metal` / `MPSMatrixMultiplication`), NPU (`CoreML` + `MLComputePlan`), and unsupported backends (`vulkan`, `nnapi`, unreviewed artifact), displaying results in the UI and writing the JSON report.

**Tech Stack:** Swift 6.0, `FederisEdge`, `Accelerate`, `Metal`, `MetalPerformanceShaders`, `CoreML`, `SwiftUI`, `xcrun devicectl`, `argent`.

**Spec:** [2026-12-14-ios-accelerator-benchmark-design.md](file:///Users/akash/Desktop/AST/federis-edge-community/docs/superpowers/specs/2026-12-14-ios-accelerator-benchmark-design.md)

## Global Constraints
- Zero external dependencies in `packages/swift/Package.swift`.
- No binary model weights or forbidden extensions committed (`scripts/verify_preview_source.py`).
- Preserve all existing `NativeStorageHost` checks so `scripts/verify_ios_native_storage_host.sh` continues to pass.
- No personal Apple `DEVELOPMENT_TEAM` hardcoded in `project.pbxproj` (pass via `xcodebuild` CLI flags).

## Review Focus
- Unreviewed `ScopedModelReview` (`licenseReviewed: false` or `localRuntimeReviewed: false`) must be denied before execution.
- Unprovisioned or mismatched runtime ID/revision must be denied before execution.
- Unsupported backends (`vulkan`, `nnapi` on iOS) must fail closed or record explicit fallback without silent misreporting.
- `MTLCommandBuffer` GPU timestamps (`gpuStartTime` / `gpuEndTime`) must be corroborated as `> 0` on physical Metal GPU.
- `NativeStorageHost` must continue passing `scripts/verify_ios_native_storage_host.sh` on iOS Simulator.

---

### Task 1: Implement `AcceleratorBenchmark.swift` and unit tests
- **Files:**
  - Create: `packages/swift/Sources/FederisEdge/AcceleratorBenchmark.swift`
  - Modify: `packages/swift/Tests/FederisEdgeTests/SignedLocalTests.swift` (or new `AcceleratorBenchmarkTests.swift` in `Tests/FederisEdgeTests/`)
- **Verification:** `swift run FederisEdgeTests tests/fixtures/governance.tsv` passes all existing + new accelerator admission/telemetry tests.

### Task 2: Extend `NativeStorageHost.swift` with governed CPU/GPU/NPU/unsupported benchmark
- **Files:**
  - Modify: `packages/swift/Tests/NativeStorageHost/NativeStorageHost.swift`
- **Verification:** Builds for `iphonesimulator` and `iphoneos`, passes `scripts/verify_ios_native_storage_host.sh`, and runs on connected iPhone 13 Pro Max (`00008110-001955200CD3801E`).

### Task 3: Verify with `argent` and record video to Desktop
- **Verification:** Use `argent` to launch/inspect `NativeStorageHost` on `00008110-001955200CD3801E`, record screen video, and save `.mp4` to `~/Desktop/`.

### Task 4: Refresh manifest & run full verification
- **Verification:** Run `swift build -c release`, `swift test`, `scripts/verify_preview_source.py`.
