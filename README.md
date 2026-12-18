<p align="center">
  <img src="docs/logo.svg" alt="Federis Edge Logo" width="110"/>
</p>

<h1 align="center">Federis Edge</h1>

<p align="center">
  <strong>One governed AI SDK for Android and iOS.</strong><br/>
  Pull device-matched models from Hugging Face, run on-device with LiteRT-LM, llama.cpp, or Core ML,<br/>
  and keep signed policies, guardrails, and encrypted audit built into every call.<br/>
  Private by default. Offline by design. Zero bundled weights or hidden cloud calls.
</p>

<p align="center">
  <a href="https://github.com/Federis-AI/federis-edge-community/releases/tag/0.1.0"><img src="https://img.shields.io/badge/Release-0.1.0-00D1FF?style=for-the-badge" alt="Federis Edge 0.1.0" /></a>&nbsp;&nbsp;<a href="https://github.com/Federis-AI/federis-edge-sample-app"><img src="https://img.shields.io/badge/Sample_App-Android-34A853?style=for-the-badge&logo=android&logoColor=white" alt="Federis Edge Android Sample App" /></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Android-API_26%2B-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android API 26+" />
  <img src="https://img.shields.io/badge/Swift_6-iOS_16%2B_%7C_macOS_13%2B-F05138?style=flat-square&logo=swift&logoColor=white" alt="Swift 6 iOS 16+ macOS 13+" />
  <a href="LICENSING.md"><img src="https://img.shields.io/badge/License-PolyForm_Small_Business_1.0.0-blue?style=flat-square" alt="PolyForm Small Business 1.0.0" /></a>
  <a href="docs/DEPENDENCY_INTEGRATION.md"><img src="https://img.shields.io/badge/Docs-Integration_Guide-000000?style=flat-square" alt="Integration Guide" /></a>
</p>

<br/>

<p align="center">
  <img src="docs/architecture.svg" alt="Federis Edge architecture: Federis Governance on top; Android (Kotlin), iOS (Swift 6), Assistant & Tools, RAG & Vector, Vision & Speech, and Model Catalog; federis-edge-core; LiteRT-LM, llama.cpp, Gemini Nano, Core ML / MLX / ONNX, and opt-in Cloud Broker; backed by Android Keystore, Apple Keychain, OpenGL ES / Metal, ARM64 CPU & AICore, and RAM/Battery/Thermal probes." width="100%"/>
</p>

<p align="center">
  <sub>One governance core for Android and iOS. Pull models sized for each phone, plug in the local runtime you want, and ship on-device AI with policies, guards, and encrypted audit built in.</sub>
</p>

---

## Local runtimes & supported integrations

The core community SDK (`0.1.0`) stays runtime-independent (no native engine binaries or model weights are bundled in SDK artifacts), so you stay in control of app size and model licenses. Here are the local runtimes and hardware integrations already wired across the ecosystem:

| Runtime / Engine | Formats | Where it's set up | Notes |
| :--- | :--- | :--- | :--- |
| **LiteRT-LM** (`0.18.0`, CPU & GPU) | `.litertlm` | [federis-edge-sample-app](https://github.com/Federis-AI/federis-edge-sample-app) (`LiteRtRuntime.kt`) · `RuntimeSupport.LITERT_TEXT` | Full Android app integration implementing `ManagedLocalRuntime`, SHA-256 model intake, memory/battery floors, and Hugging Face `.litertlm` pulling |
| **llama.cpp** (`v1.1.1`, CPU) | `.gguf` | [`tests/device/android-rollout/`](tests/device/android-rollout/) · `GgufModels.kt` | Verified end-to-end on physical Android (SmolLM2 1.7B `q4_k_m` & 360M `q8_0`) with GGUF v2/v3 header + SHA-256 inspection (`QwenGguf`, `SmolLmGguf` presets) |
| **Google ML Kit / Gemini Nano** (AICore) | System-managed | [federis-edge-sample-app](https://github.com/Federis-AI/federis-edge-sample-app) (`-PenableGeminiNano=true`) | Optional host build for AICore-capable Android devices; separate Google ML Kit GenAI terms apply to the host app |
| **OpenGL ES / GPU & Diagnostics** | Device probes | `AndroidAcceleratorDiagnostics`, `AndroidGpuHeadroom`, `GpuComputeFixture` | Advertised GLES 3.1+ / Vulkan / CPU-feature inspection and explicit GPU/NPU admission probes |
| **iOS / macOS host runtimes** (Core ML, MLX, llama.cpp, `AVSpeechSynthesizer`) | `.mlmodelc` / `.gguf` / PCM16 | `ScopedLocalProvider`, `ScopedModelIntake`, `ScopedLocalMediaFeature`, `ScopedSpeechSynthesisFeature`, [`NativeStorageHost`](packages/swift/Tests/NativeStorageHost/NativeStorageHost.swift) | Physical iPhone verified for Keychain storage, `NSFileProtection`, signed rollback denial, and offline multilingual speech verification |

---

## Pull models from Hugging Face per device

Discover, rank, and download models tailored to each user's hardware — with **explicit consent** and **SHA-256 verification** on every pull:

1. **Inspect device capabilities (`AndroidDeviceProfiler` / `AndroidAcceleratorDiagnostics`):** Reads total/available RAM, 64-bit/32-bit ABIs, `/proc/cpuinfo` flags, GLES/Vulkan support, and GPU model.
2. **Discover & assess fit (`HuggingFaceCatalog.listDeviceModels` + `DeviceModelMatcher`):** Resolves Hugging Face repos pinned to 40-hex commit revisions and checks format, ABI, CPU feature, GPU, and RAM fit (`CANDIDATE`, `NEEDS_MEMORY`, `UNSUPPORTED`, `UNKNOWN`) — or pick from built-in presets (`QwenGguf`, `SmolLmGguf`, `EmbeddingGemma`).
3. **Calibrate & rank speed (`AndroidPerformanceCalibrator` + `ModelRecommender`):** Measures memory bandwidth offline and ranks models into `SMOOTH` (≥ 15 tok/s), `USABLE` (≥ 3 tok/s), `TOO_HEAVY`, `UNSUPPORTED`, or `UNKNOWN`, preferring measured on-device throughput and adjusting for thermal throttling.
4. **Pull with SHA-256 & consent verification:**
   - **Android (`ModelProvisioner`):** Resumable, file-locked downloads requiring explicit `ModelDownloadConsent` (bound to repo, commit SHA, SHA-256, and reviewed license), +64 MiB storage headroom, full SHA-256 verification, and `downloadAndConfigure(...)` binding to your `LocalModelLoader`.
   - **Swift (`URLSessionModelDownload` + `ScopedModelIntake`):** Ephemeral `URLSession` locked to `huggingface.co` + approved redirect hosts, atomic staging in app-private storage, SHA-256 + GGUF v2/v3 verification, and read-only `FileHandle` handoff after `ScopedModelReview`.

```kotlin
// 1. Inspect this device and query Hugging Face for compatible models (explicit network consent required)
val device = AndroidDeviceProfiler.inspect(appContext)
val page = HuggingFaceCatalog().listDeviceModels(device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU, networkAuthorized = true)

// 2. Calibrate memory bandwidth offline and rank candidates for this device
val calibration = AndroidPerformanceCalibrator.measure()
val profile = DevicePerformanceProfile(calibration.deviceFingerprint, calibration.memoryBandwidthBytesPerSecond, calibration.measuredAtMillis)
val ranked = ModelRecommender.recommend(
    artifacts = page.models.flatMap { entry -> entry.assessments.map { it.artifact } },
    device = device,
    runtime = RuntimeSupport.LITERT_TEXT,
    profile = profile
)

// 3. Download & verify SHA-256 under explicit consent, then bind to your local runtime adapter
val chosen = ranked.first().artifact
val configured = ModelProvisioner(modelsDir).downloadAndConfigure(
    artifact = chosen,
    consent = ModelDownloadConsent(
        networkAuthorized = true,
        licenseReviewed = true,
        repository = chosen.repository,
        revision = chosen.revision,
        sha256 = chosen.sha256,
        license = chosen.license
    ),
    device = device,
    runtime = RuntimeSupport.LITERT_TEXT,
    backend = Accelerator.CPU,
    loader = myLocalModelLoader // e.g., LiteRtRuntime.loader(...) or a llama.cpp LocalModelLoader
)
```

---

## What you can build

| Capability | Android (`0.1.0`) | Swift / iOS (`FederisEdge`) |
| :--- | :--- | :--- |
| **Signed policy & anti-rollback** | `PolicyAuthoring`, `SignedPolicyVerifier`, `FederisEdge` | `SwiftSignedPolicyVerifier`, `SignedLocalEdge`, `EncryptedPolicyWatermarkStore` |
| **Hardware key custody & audit** | `AndroidSecureStores`, `AndroidAuditSigningKeys`, `AuditExportVerifier` | `AppleKeychainVault`, `PlatformSecureStores`, `AppleAuditSigningKeys`, `SwiftAuditSnapshot` |
| **Guards & resource probes** | `LiteralBlockGuard`, transforming guards, `AndroidRuntimeResourceProbe` | `Guard`, `ScopedTransformingGuard`, `ScopedResourceProbe` |
| **Accelerator admission & telemetry** | `AndroidAcceleratorDiagnostics`, `AndroidRuntimeResourceProbe` | `ScopedAcceleratorAdmission`, `ScopedRuntimeProvisioning`, `ScopedAcceleratorTelemetry`, `ScopedProcessTelemetry` |
| **Assistant, JSON & tools** | `EdgeAI` (`generate`, `generateStructured`, `chat`, `chatRemembered`), `ConversationMemory` | `ScopedLocalAssistant`, `ScopedObjectSchema`, `ScopedTool`, `ScopedConversationMemory` |
| **Permission-scoped external host** | `PermissionScopedHost` example + `HostChecks` | Maps to `ScopedLocalAssistant.chat(prompt:tools:authorize:)` |
| **Private RAG & vector store** | `LocalRagFeature`, `AndroidVectorDatabase`, `AndroidLocalRag` (SQLite + ACLs) | `ScopedLocalRag`, `ScopedEmbeddingProvider` (encrypted persistent index + ACLs) |
| **Visual, video & media** | `LocalImageFeature`, `VisualEmbeddingFeature`, `DirectMediaSearch`, `AndroidSemanticMediaSearch`, `GovernedImageUpscale` prototype | `ScopedLocalMediaFeature`, `ScopedImageEmbeddingFeature`, `ScopedDirectVisualIndex`, `ScopedContinuousVideoAnalyzer` |
| **Speech & audio** | `LocalAudioFeature`, `Pcm16AudioClip` (16 kHz PCM16) | `ScopedPCM16Audio`, `ScopedSpeechSynthesisFeature`, `OfflineSpeechVerification` |
| **Catalog, HF pull & recommender** | `HuggingFaceCatalog`, `DeviceModelMatcher`, `ModelRecommender`, `AndroidPerformanceCalibrator`, `ModelProvisioner`, `GgufModels`, `EmbeddingGemma` | `ScopedModelArtifact`, `URLSessionModelDownload`, `ScopedModelIntake` |
| **Explicit cloud broker** | `BrokerCloudProvider`, `HttpsBrokerTransport`, `ScopedCredential` | `ScopedBrokerCloudProvider`, `ScopedBrokerTransport`, `ScopedBrokerCredential` |
| **Rollout & regression gates** | `LocalModelEvaluation`, `LocalDeploymentReview`, `LocalDeploymentRegression`, `LocalDeploymentHandoff`, `RolloutHandoff` | `ScopedLocalEvaluation`, `ScopedEvaluationComparison`, `ScopedDeploymentReview` |

---

## See it in action — Sample App

Explore the official native Android showcase in **[Federis-AI/federis-edge-sample-app](https://github.com/Federis-AI/federis-edge-sample-app)** to see Federis Edge running real on-device inference with **LiteRT-LM (`.litertlm`)** and optional **Gemini Nano**:

- **Zero bundled weights:** Fresh installs wait until you import a `.litertlm` file or pull a verified model from Hugging Face into app-private storage (with SHA-256 display and memory/battery checks).
- **Everyday AI tools:** Six local workflows (reply helper, writing polish, summarization, translation, meal ideas, day planning) wired through signed policies and encrypted audit.
- **Live Policy & Guardrail Gallery:** Test secret blocking, email redaction, purpose/classification rules, size limits, and local-only routing interactively on-device.

```sh
# 1. Build the local Maven bundle from this repo (0.1.0)
cd packages/android
./gradlew -PfederisDeveloperPreview=true bundleSdk
export FEDERIS_SDK_MAVEN_REPO="$PWD/build/0.1.0/sdk-bundle/maven"

# 2. Verify and run the sample app (clone Federis-AI/federis-edge-sample-app alongside)
cd ../../../federis-edge-sample-app
./gradlew verifySample
```

---

## Quick start

All packages in **0.1.0** track the pinned version **`0.1.0`**, so two developers building from this tag get identical bits. [Download 0.1.0](https://github.com/Federis-AI/federis-edge-community/releases/tag/0.1.0)

<details open>
<summary><b>Android / Kotlin</b> (API 26+, JDK 17, Kotlin 2.4.0)</summary>

<br/>

1. **Verify and bundle all seven runtime-independent modules** (`verifySdk` + `bundleSdk`):

```sh
cd packages/android
./gradlew -PfederisDeveloperPreview=true verifySdk
./gradlew -PfederisDeveloperPreview=true bundleSdk
```

2. **Initialize a governed local coordinator & assistant** in your app (see [DEPENDENCY_INTEGRATION.md](docs/DEPENDENCY_INTEGRATION.md) for Gradle & version catalog setup):

```kotlin
val feature = LocalFeature(
    Route("local", "runtime-id", "model-id", ProviderKind.LOCAL),
    purpose = "assistant",
    classification = "internal"
)

val edge = AndroidFederisEdge.initializeLocal(
    context = appContext,
    namespace = "app-assistant",
    feature = feature,
    signedPolicyBytes = verifiedPolicyBundleBytes,
    pinnedKeys = mapOf("authority" to pinnedAuthorityPublicKey),
    runtime = myHostLocalRuntime, // e.g. LiteRtRuntime or llama.cpp adapter
    guards = mapOf("input" to inputGuard, "output" to outputGuard),
    contexts = ContextResolver { TrustedContext(Assurance.PLATFORM_VERIFIED, setOf("assistant"), setOf("internal")) }
)

val ai = EdgeAI(edge, Request("", purpose = "assistant", classification = "internal"))
val response = ai.generate("Summarize this maintenance checklist.")
```

[Integration guide](docs/DEPENDENCY_INTEGRATION.md) · [Inventory tool example](docs/examples/developer-api/InventoryAssistant.kt) · [Permission-scoped host example](docs/examples/developer-api/PermissionScopedHost.kt)

</details>

<details open>
<summary><b>iOS / macOS / Swift</b> (Swift 6, iOS 16+, macOS 13+)</summary>

<br/>

1. **Add via Swift Package Manager** in Xcode (`File → Add Package Dependencies…`), enter this repository URL, select exact version **`0.1.0`**, and add **`FederisEdge`**.

2. **Run the signed local pipeline** (no external Swift packages required):

```swift
import FederisEdge

let stores = try await PlatformSecureStores.enroll(directory: appSupportDir, namespace: "assistant", vault: vault)
let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": authorityPublicKey], state: stores.policy)

let edge = try await SignedLocalEdge.initialize(
    bundle: signedPolicyBundle,
    verifier: verifier,
    provider: myLocalProvider,
    identity: myIdentityResolver,
    resources: myResourceProbe,
    guards: ["input": inputGuard, "output": outputGuard],
    audit: stores.audit
)

let result = try await edge.generate("Summarize this maintenance checklist.", purpose: "assistant", classification: "internal")
```

3. **Run local Swift & iOS verification** from the repository root:

```sh
swift run FederisEdgeTests tests/fixtures/governance.tsv
swift run edge-example
swift build -c release

# With Xcode installed:
bash scripts/verify_ios_simulator.sh <available-simulator-UUID>
bash scripts/verify_ios_native_storage_host.sh <available-simulator-UUID>
```

[Swift integration guide](docs/SWIFT.md) · [Executable demo](packages/swift/Sources/EdgeExample/main.swift)

</details>

---

## Modules & SDK inventory

| Platform | Module / Product | Coordinate / Import | Purpose |
| :--- | :--- | :--- | :--- |
| **Android** | `core` | `com.federis.edge:core:0.1.0` | Signed policies, guards, `FederisEdge`, encrypted stores, audio/image tickets, signed audit export |
| **Android** | `platform` | `com.federis.edge:platform:0.1.0` | Android Keystore key wrapping, atomic encrypted storage, device profiler, bandwidth calibrator, thermal/GPU/resource probes |
| **Android** | `assistant` | `com.federis.edge:assistant:0.1.0` | `EdgeAI`, typed JSON output, host-authorized tool loop, consented `ConversationMemory` |
| **Android** | `catalog` | `com.federis.edge:catalog:0.1.0` | Hugging Face catalog, SHA-256 model provisioner, GGUF inspection, `ModelRecommender`, deployment review & handoff |
| **Android** | `rag` | `com.federis.edge:rag:0.1.0` | Governed document indexing, retrieval, and visual embedding features |
| **Android** | `vector` | `com.federis.edge:vector:0.1.0` | Encrypted SQLite vector database (`AndroidVectorDatabase`), `AndroidLocalRag`, `DirectMediaSearch`, `AndroidSemanticMediaSearch` |
| **Android** | `cloud` | `com.federis.edge:cloud:0.1.0` | Explicit opt-in HTTPS cloud broker with short-lived host credentials |
| **Swift** | `FederisEdge` | `FederisEdge` (SwiftPM) | Full governance, Keychain stores, Hugging Face/verified model intake, assistant, RAG, visual/video/speech, accelerator admission, deployment review |

---

## Documentation & examples

- **Setup & integration:** [Dependency & Gradle/SwiftPM setup](docs/DEPENDENCY_INTEGRATION.md) · [Swift / iOS guide](docs/SWIFT.md) · [Sample Android app](https://github.com/Federis-AI/federis-edge-sample-app)
- **Architecture & patterns:** [Permission-scoped external host](docs/HOST_INTEGRATION.md) · [Physical-device rollout review](docs/DEPLOYMENT_REVIEW.md) · [Generative media feasibility study](docs/GENERATIVE_MEDIA_EVALUATION.md)
- **Runnable Kotlin examples:** [`docs/examples/`](docs/examples/) (assistant tools, permission-scoped host, private RAG, audit signing/verification, rollout review & handoff, media & evaluation)
- **Device verification harness:** [`tests/device/android-rollout/`](tests/device/android-rollout/) (end-to-end physical Android rollout harness & evidence with `llama.cpp`)

---

## Licensing, security & contributing

- **Licensing:** First-party SDK source is copyright AI Arsenal Private Limited and licensed under [PolyForm Small Business 1.0.0](LICENSE) with [additional personal and independent developer permissions](ADDITIONAL_PERMISSIONS.md). Enterprise and non-qualifying commercial uses require a separate commercial license. See [LICENSING.md](LICENSING.md) and [third-party notices](third-party/README.md).
- **Security:** Never commit credentials, private signing keys, customer data, or unreviewed binary payloads. Report suspected vulnerabilities privately — see [SECURITY.md](SECURITY.md).
- **Contributing:** External contributions use `git commit -s` (DCO) and the [contributor agreement](CONTRIBUTOR_AGREEMENT.md). See [CONTRIBUTING.md](CONTRIBUTING.md), our [Code of Conduct](CODE_OF_CONDUCT.md), and the [issue tracker](https://github.com/Federis-AI/federis-edge-community/issues).
