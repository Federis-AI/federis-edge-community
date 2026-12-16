# Swift SDK Integration Guide

The Swift package **`FederisEdge`** ships as a single Swift 6 library with **zero external dependencies**, targeting **iOS 16+** and **macOS 13+** using Apple system frameworks (`Foundation`, `Security`, `CryptoKit`, `Darwin`).

> **Scope boundary:** Like the Android modules, `FederisEdge` stays runtime-independent. Native model inference, audio capture, media decoding, and model storage outside app-private containers belong to the host application. Never embed signing private keys or static cloud credentials in app binaries.

## Package & Installation

The root [`Package.swift`](../Package.swift) exposes the `FederisEdge` library product (alongside the deterministic `edge-example` executable and `FederisEdgeTests`). A separate manifest inside [`packages/swift/`](../packages/swift/) exists strictly for simulator and native storage harness scripts—host apps should always reference the **repository root**.

Follow [DEPENDENCY_INTEGRATION.md](DEPENDENCY_INTEGRATION.md#swift--ios-single-swiftpm-package) for Xcode and SwiftPM wiring, and review [third-party notices](../third-party/README.md).

## Capability & API Map

All Swift governance and feature APIs live under `FederisEdge`:

| Capability | Primary Swift Types | Role |
| :--- | :--- | :--- |
| **Signed governance & policy** | `SignedLocalEdge`, `SwiftSignedPolicyVerifier`, `ScopedContext`, `ScopedLimits`, `ScopedTransformingGuard` | Enforces signed policies, context assurance, resource bounds, and fail-closed guards |
| **Encrypted Keychain storage & audit** | `AppleKeychainVault`, `PlatformSecureStores`, `EncryptedPolicyWatermarkStore`, `EncryptedLocalAuditStore`, `SwiftAuditSnapshot` | Keychain-backed key wrapping, anti-rollback watermark, encrypted audit logs, and signed export |
| **Assistant, JSON & tools** | `ScopedLocalAssistant`, `ScopedObjectSchema`, `ScopedStructuredResult`, `ScopedTool`, `ScopedConversationMemory` | Typed JSON decoding, host-authorized sequential tool loop, and consented memory |
| **Model intake & verification** | `ScopedModelIntake`, `ScopedModelArtifact`, `ScopedModelReview`, `ScopedGGUFHeader`, `URLSessionModelDownload` | Pinning by repo/revision/SHA-256, GGUF inspection, and explicit review gates |
| **Local RAG & visual/video search** | `ScopedLocalRag`, `ScopedDirectVisualIndex`, `ScopedImageEmbeddingFeature`, `ScopedContinuousVideoAnalyzer` | Bounded document retrieval, direct visual ranking, and sequential video frame observation |
| **Offline speech & audio** | `ScopedSpeechSynthesisFeature`, `ScopedSpeechSessionController`, `ScopedSpeechQualityMetrics` | Governed speech synthesis/capture bounds, interruption handling, and WER/CER evaluation |
| **Accelerator admission & telemetry** | `ScopedAcceleratorAdmission`, `ScopedRuntimeProvisioning`, `ScopedAcceleratorTelemetry`, `ScopedProcessTelemetry` | Validates requested backends (`cpu`, `gpu`, `npu`, etc.) against provisioned runtime & memory/thermal telemetry |
| **Explicit cloud routing** | `ScopedBrokerCloudProvider`, `URLSessionBrokerTransport`, `ScopedBrokerCredential` | Opt-in HTTPS cloud route with short-lived host-supplied credentials (no implicit fallback) |
| **Evaluation & deployment review** | `ScopedLocalEvaluation`, `ScopedDeploymentReview`, `ScopedDeploymentDraft` | Deterministic/host-reported evaluation suites and baseline-vs-candidate regression checks |

## Quick Initialization Pattern

Use `AppleKeychainVault` + `PlatformSecureStores.enroll(...)` in production iOS/macOS apps (do not ship development fakes or ephemeral keys from `EdgeExample`):

```swift
import CryptoKit
import FederisEdge
import Foundation

let supportDir = try FileManager.default.url(
    for: .applicationSupportDirectory,
    in: .userDomainMask,
    appropriateFor: nil,
    create: true
)
let vault = try AppleKeychainVault(applicationNamespace: "com.example.myapp")
let stores = try await PlatformSecureStores.enroll(
    directory: supportDir.appendingPathComponent("federis-edge", isDirectory: true),
    namespace: "assistant-main",
    vault: vault
)

let verifier = try SwiftSignedPolicyVerifier(
    pinnedKeys: ["authority": pinnedPublicKeyDER],
    state: stores.policy,
    clock: SystemSwiftPolicyClock()
)

let edge = try await SignedLocalEdge.initialize(
    bundle: signedPolicyData,
    verifier: verifier,
    provider: hostProvider,     // ScopedLocalProvider wrapping MLX / Core ML / llama.cpp
    identity: hostIdentity,     // ScopedIdentityResolver
    resources: hostResources,   // ScopedResourceProbe
    guards: ["input": inputGuard, "output": outputGuard],
    audit: stores.audit
)
```

## Privacy Manifest & File Intake Rules

- **Privacy Manifest (`PrivacyInfo.xcprivacy`):** Bundled automatically as a SwiftPM resource on `FederisEdge`. It declares file-timestamp reason **`C617.1` (app container only)** and implements no tracking or SDK data-collection service. Host apps must still review the merged Xcode Privacy Report for their own configured providers, transfers, and analytics before App Store submission.
- **App-private storage requirement:** On iOS, copy user-selected external models into your app-private container (for example under Application Support) before calling `ScopedModelIntake`. External URLs, App Group shared paths, and symbolic links are rejected by the SDK's file metadata checks (`NSFileProtectionCompleteUntilFirstUserAuthentication` enforcement and symlink refusal).

## Verification & Platform Status

Run locally from the repository root:

```bash
# Deterministic signed governance & shared cross-platform fixtures
swift run edge-example
swift run FederisEdgeTests tests/fixtures/governance.tsv
swift build -c release

# Full Xcode simulator & independent native-storage host verification (macOS)
bash scripts/verify_ios_simulator.sh <available-simulator-UUID>
bash scripts/verify_ios_native_storage_host.sh <available-simulator-UUID>

# Same storage checks on a connected iPhone (see IOS_DEVICE_STORAGE.md)
bash scripts/verify_ios_physical_storage_host.sh <device-UDID> <team-ID> <bundle-ID-you-can-sign>
```

> `verify_ios_native_storage_host.sh` builds a synthetic independent host app (`NativeStorageHost`) with simulator-only entitlements—do not ship that test harness in a production app.

**Support status:** The declared **iOS 16 / macOS 13** deployment targets are build targets, not a blanket device compatibility guarantee. Physical iPhone verification currently covers `NativeStorageHost` encrypted storage, Keychain wrapping, file protection, signed policy rollback checks (`#19`, with its [recorded baseline and limits](IOS_DEVICE_STORAGE.md)), and CPU/Metal/CoreML-ANE governed accelerator checks (`#24`); wider media/quality benchmarks, live cloud broker tests, and sustained resource stress runs remain open on GitHub issues.

See [LICENSE](../LICENSE), [NOTICE](../NOTICE), [ADDITIONAL_PERMISSIONS.md](../ADDITIONAL_PERMISSIONS.md), and [LICENSING.md](../LICENSING.md) for distribution and commercial terms.
