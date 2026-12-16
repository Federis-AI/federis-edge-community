# Release Notes — Federis Edge 0.1.0

[GitHub release (`0.1.0`)](https://github.com/Federis-AI/federis-edge-community/releases/tag/0.1.0) · [Dependency integration guide](docs/DEPENDENCY_INTEGRATION.md) · [Swift guide](docs/SWIFT.md)

Federis Edge **`0.1.0`** delivers the runtime-independent Android (`com.federis.edge:*`) and Swift (`FederisEdge`) governance SDK with encrypted persistence, signed policy verification, device-aware model intake and recommendations, hardened storage, and Git history secret scanning + contributor clearance CI gates.

## Highlights

- **Signed Fail-Closed Governance (`core`, `platform`, `FederisEdge`):** Pinned-key policy verification, anti-rollback watermarks, input/output content guards, resource probes, Keystore/Keychain key wrapping, atomic encrypted stores, and independently verifiable signed audit export.
- **Assistant, Typed JSON & Authorized Tools (`assistant`, `FederisEdge`):** `EdgeAI` / `ScopedLocalAssistant` structured JSON decoding, sequential host-authorized tool calls, permission-scoped host integration (`docs/HOST_INTEGRATION.md`), and consented `ConversationMemory`.
- **Hugging Face Intake, Recommendations & RAG (`catalog`, `rag`, `vector`, `FederisEdge`):** SHA-256 `ModelProvisioner`, GGUF header inspection, hardware-aware `ModelRecommender` and calibration probes (`#17`), encrypted SQLite `AndroidVectorDatabase` / `AndroidLocalRag`, and `DirectMediaSearch` / `ScopedDirectVisualIndex`.
- **Rollout Review, Accelerator & Speech Verification:** Physical-device rollout evaluation and consented reviewer handoff (`docs/DEPLOYMENT_REVIEW.md`, `#25`), physical GPU/NPU governed benchmark and Swift accelerator route admission (`ScopedAcceleratorAdmission`, `#24`), offline multilingual speech bounds and WER/CER verification (`#27`), and explicit opt-in cloud broker (`cloud` / `ScopedBrokerCloudProvider`).
- **Generative Media Evaluation Contract:** Initial bounded image-upscaling host-adapter contract and feasibility study (`docs/GENERATIVE_MEDIA_EVALUATION.md`, `#22`).

## Verification Summary

- **Android (`verifySdk`):** Verified across all 7 runtime-independent modules (`core`, `platform`, `assistant`, `catalog`, `rag`, `vector`, `cloud`) and runtime dependency/API baseline checks.
- **Physical Android (`motorola edge 70 fusion`, LG G8X):** Verified end-to-end deployment review and consented handoff with `llama.cpp v1.1.1` (`tests/device/android-rollout/`) and CPU vs. GLES GPU benchmark / NPU fallback checks (`PlatformChecks`, `#24`).
- **Swift & iOS:** Verified via `FederisEdgeTests` (signed governance, accelerator admission, and shared fixtures), iOS Simulator (`NativeStorageHost`), and physical iPhone secure storage, policy rollback (`#19`), and CPU/Metal/CoreML-ANE checks (`#24`).

## Known Limitations (Pre-`1.0.0`)

- Public APIs may change before a stable `1.0.0` release.
- Native inference engines and model weights are not bundled; host apps integrate compatible runtimes and clear model licenses independently.
- Wider media/quality benchmarks, live cloud broker verification, and sustained resource stress runs remain open.

## Documentation, Security & Maintenance

- Renamed version from `0.1.0-preview.5` to `0.1.0` across Gradle configs, version catalog, manifests, and documentation.
- Updated [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md), [LICENSING.md](LICENSING.md), [DEPENDENCY_INTEGRATION.md](docs/DEPENDENCY_INTEGRATION.md), and [SWIFT.md](docs/SWIFT.md).
- Report suspected security vulnerabilities privately to **contact@federis.in** (see [SECURITY.md](SECURITY.md)) and conduct concerns to **contact@federis.in** (`Federis Edge conduct report`).
- Prior preview artifacts retain their original version and licensing history; Kotlin stdlib BSL-1.0 attribution (`third-party/kotlin-stdlib-NOTICE.md`) scopes to the pinned JVM JAR; Android Maven POM `url` points to this repository.
