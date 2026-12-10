# Federis Edge — Developer Preview

**Private AI. Wherever it runs. Governed by design.**

Federis Edge by [Federis AI](https://federis.in) is a runtime-independent mobile AI governance SDK for Android and iOS. Bring a separately licensed on-device runtime or an explicitly configured cloud provider. Signed policy, context, input/output guards, limits and audit govern the buffered result.

**0.1.0-preview.5 — source-available Developer Preview.** Download or clone the tagged source. Host apps supply their runtime, model weights and cloud services separately. Uses outside the PolyForm Small Business license and the additional personal and developer permissions require separate commercial rights. [GitHub prerelease](https://github.com/Federis-AI/federis-edge-community/releases/tag/0.1.0-preview.5) · [Licensing](LICENSING.md)

## Android

Seven modules: `core`, `platform`, `cloud`, `catalog`, `rag`, `vector`, `assistant`. JDK 17, Android SDK 36, minimum API 26; the source snapshot enables only preview modules. Build and run the synthetic verification:

```sh
cd packages/android
./gradlew -PfederisDeveloperPreview=true verifySdk
```

Run `./gradlew -PfederisDeveloperPreview=true bundleSdk` from `packages/android` to build the seven Android modules into a local Maven repository. Configure your app to use that repository and preserve the dependency metadata and notices. [Android and Swift integration guide](docs/DEPENDENCY_INTEGRATION.md) · [Inventory example](docs/examples/developer-api/InventoryAssistant.kt)

## Swift / iOS

Swift 6, iOS 16+ and macOS 13+ declared targets. The root Swift package exposes the `FederisEdge` library without external dependencies. Add this Git repository to Xcode with the exact version `0.1.0-preview.5`, or add a local checkout as a package dependency. Select the `FederisEdge` product.

```sh
swift run FederisEdgeTests tests/fixtures/governance.tsv
swift run edge-example
swift build -c release
```

For native simulator verification, use `bash scripts/verify_ios_simulator.sh <available-simulator-UUID>` with full Xcode. See [Swift integration](docs/SWIFT.md). Runtime-independent tests and narrow real-model simulator evidence exist; physical iPhone, actual ANE, broader runtime and quality acceptance remain open.

## Governance and release boundaries

All local and cloud inference must pass through the SDK. The host supplies trusted context, licensed models, persistent state, guards and runtime adapters. No implicit download, telemetry or cloud fallback. The SDK cannot sandbox malicious host code or guarantee safety on compromised devices. The checkout includes no operational keys, personal records, proprietary runtime or test-device logs.

See [security reporting](SECURITY.md), [contribution policy](CONTRIBUTING.md), [third-party notices](third-party/README.md), and [release notes](RELEASE_NOTES.md).
