# Federis Edge — Developer Preview

**Private AI. Wherever it runs. Governed by design.**

Federis Edge by [Federis AI](https://federis.in) is a runtime-independent mobile AI governance SDK for Android and iOS. Bring a separately licensed on-device runtime or an explicitly configured cloud provider. Signed policy, context, input/output guards, limits and audit govern the buffered result.

**0.1.0-preview.5 — combined private review candidate.** No production, compliance, device or complete safety certification. No runtime, weights, native inference libraries, cloud service or private sample app is distributed. The preview is source-available under PolyForm Small Business with additional personal/developer permissions; nonqualifying enterprise use requires commercial rights. See [licensing](LICENSING.md).

## Android

Seven modules: `core`, `platform`, `cloud`, `catalog`, `rag`, `vector`, `assistant`. JDK 17, Android SDK 36, minimum API 26; the source snapshot enables only preview modules. Build and run the synthetic verification:

```sh
cd packages/android
./gradlew -PfederisDeveloperPreview=true verifySdk
```

The separate Android Maven candidate contains seven matching `0.1.0-preview.5` artifacts, sources, notices and a deterministic starter. Use the included repository and preserve dependency metadata. Add `implementation("com.federis.edge:platform:0.1.0-preview.5")` and `implementation("com.federis.edge:assistant:0.1.0-preview.5")` in your app module after configuring the local Maven repository. See the [copy-paste Android and Swift integration guide](docs/DEPENDENCY_INTEGRATION.md), [optional Gradle catalog](third-party/android.versions.toml) and [inventory example](docs/examples/developer-api/InventoryAssistant.kt).

## Swift / iOS

Swift 6, iOS 16+ and macOS 13+ declared targets. The root Swift package exposes the `FederisEdge` library without external dependencies. For local development, add this repository's extracted root as a Swift package dependency in Xcode and select `FederisEdge`. A future approved Git tag can be used as the explicit version; no public tag exists yet.

```sh
swift run FederisEdgeTests tests/fixtures/governance.tsv
swift run edge-example
swift build -c release
```

For native simulator verification, use `bash scripts/verify_ios_simulator.sh <available-simulator-UUID>` with full Xcode. See [Swift integration](docs/SWIFT.md). Runtime-independent tests and narrow real-model simulator evidence exist; physical iPhone, actual ANE, broader runtime and quality acceptance remain open.

## Governance and release boundaries

All local and cloud inference must pass through the SDK. The host supplies trusted context, licensed models, persistent state, guards and runtime adapters. No implicit download, telemetry or cloud fallback. The SDK cannot sandbox malicious host code or guarantee safety on compromised devices. The checkout includes no operational keys, personal records, proprietary runtime or test-device logs.

See [security](SECURITY.md), [contributing](CONTRIBUTING.md), [central third-party inventory and license notices](third-party/README.md), [release notes](RELEASE_NOTES.md) and [license](LICENSE). This candidate is for private review until exact legal and release-owner approval. Do not publish or distribute it externally before that approval.
