# Federis Edge Community

Federis Edge is an Android and iOS SDK for apps that use AI and need to control what a model can see and what its response can do. For example, a field app can use an on-device model to answer questions about service manuals. The app chooses the model and runtime. Federis Edge checks whether the request is allowed, checks the answer before returning it, and records the decision for audit.

**Developer Preview 5** is available on GitHub. Package managers use the exact version `0.1.0-preview.5`, so two developers following the same setup can build against the same source. [Download Developer Preview 5](https://github.com/Federis-AI/federis-edge-community/releases/tag/0.1.0-preview.5)

## Try it on Android

With JDK 17 and Android SDK 36 installed, run the fixture suite from a checkout. The SDK targets Android API 26 and later.

```sh
cd packages/android
./gradlew -PfederisDeveloperPreview=true verifySdk
```

To use the SDK in your app, run `./gradlew -PfederisDeveloperPreview=true bundleSdk` in the same directory. This builds the seven modules into a local Maven repository. The integration guide shows how to add it to your Gradle project, and the inventory example shows how to wire up an assistant with app-approved tools. [Integration guide](docs/DEPENDENCY_INTEGRATION.md) · [Inventory example](docs/examples/developer-api/InventoryAssistant.kt)

## Try it on iOS

Add this repository as a package dependency in Xcode, choose exact version `0.1.0-preview.5`, and select `FederisEdge`. The package uses Swift 6 and declares iOS 16 and macOS 13 as its minimum versions. To try the included example from a checkout, run the following at the repository root.

```sh
swift run FederisEdgeTests tests/fixtures/governance.tsv
swift run edge-example
swift build -c release
```

The preview has passed the iOS simulator suite. Physical iPhone testing and device accelerator measurements are still open. You can run the simulator checks with `bash scripts/verify_ios_simulator.sh <available-simulator-UUID>`. [Swift integration](docs/SWIFT.md)

## What your app provides

Your app supplies the trusted request context, guards, storage, and adapters for whichever models it uses. Route inference through the SDK so signed policy, resource limits, and audit rules apply. Cloud use requires an explicitly configured route. The SDK does not download models or switch to a cloud provider on its own.

## Licensing and feedback

The source is available under PolyForm Small Business with additional personal and developer permissions. Uses outside those grants require separate commercial rights. [Licensing](LICENSING.md) · [Third-party notices](third-party/README.md)

Use the issue tracker for bugs and roadmap work, and the private reporting channel for vulnerabilities. [Issues](https://github.com/Federis-AI/federis-edge-community/issues) · [Security reporting](SECURITY.md) · [Contribution policy](CONTRIBUTING.md)
