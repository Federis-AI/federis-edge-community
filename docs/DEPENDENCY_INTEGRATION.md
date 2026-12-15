# Integrate Federis Edge in your app

The runtime-independent SDK is source-available under [PolyForm Small Business 1.0.0](../LICENSE) with [additional personal and independent developer permissions](../ADDITIONAL_PERMISSIONS.md). Uses outside these grants require separate commercial rights. Build Android from the tagged source and use the pinned `0.1.0` tag (or local repository checkout) for Swift Package Manager. [0.1.0 release source](https://github.com/Federis-AI/federis-edge-community/releases/tag/0.1.0) · [Third-party notices](../third-party/README.md)

## Table of Contents

- [Android: Gradle & Maven Bundle](#android-gradle--maven-bundle)
- [Android Module Selection & Transitive Dependencies](#android-module-selection--transitive-dependencies)
- [Optional Gradle Version Catalog](#optional-gradle-version-catalog)
- [Android Manifest Permissions, Keystore & R8/ProGuard](#android-manifest-permissions-keystore--r8proguard)
- [Swift / iOS: Single SwiftPM Package](#swift--ios-single-swiftpm-package)
- [Minimal Initialization Wiring](#minimal-initialization-wiring)
- [Bringing Your Own Model Runtime or Cloud Provider](#bringing-your-own-model-runtime-or-cloud-provider)

## Android: Gradle & Maven Bundle

Use **JDK 17**, **Gradle 8.14.3**, **Kotlin 2.4.0**, **`compileSdk = 36`**, and **`minSdk = 26`** in the tested configuration. Kotlin 2.4 requires compatible D8/R8 (at least R8 `9.1.29`); the tested configuration uses AGP `8.13.0` with R8 `9.5.23`. See [Android's Kotlin compatibility table](https://developer.android.com/build/kotlin-support).

1. From the repository root checkout, build the local Maven bundle and copy both the Maven repository and notices into your app repo:
   ```sh
   (cd packages/android && ./gradlew -PfederisDeveloperPreview=true bundleSdk)
   ```
   Copy:
   - `packages/android/build/0.1.0/sdk-bundle/maven/` → `vendor/federis-edge/maven/`
   - `third-party/` → `vendor/federis-edge/third-party/` (retains upstream license texts and `android.versions.toml`)
2. In your app's root `settings.gradle.kts`, register the local Maven directory using `exclusiveContent` while keeping plugin repositories in `pluginManagement`:
   ```kotlin
   dependencyResolutionManagement {
       repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
       repositories {
           exclusiveContent {
               forRepository { maven { url = uri("vendor/federis-edge/maven") } }
               filter { includeGroup("com.federis.edge") }
           }
           google()
           mavenCentral()
       }
   }
   ```
3. Add dependencies in your app module's `build.gradle.kts`:
   ```kotlin
   dependencies {
       implementation("com.federis.edge:platform:0.1.0")
       implementation("com.federis.edge:assistant:0.1.0")
   }
   ```

## Android Module Selection & Transitive Dependencies

Gradle resolves `core`, Kotlin stdlib, and coroutines automatically; `assistant` and `catalog` also resolve Gson (`com.google.code.gson:gson:2.14.0`) and `error_prone_annotations`. Do not copy JARs manually or disable transitive resolution. Add optional feature modules only when needed:

| Feature | Dependency (`0.1.0` for each) | Key capabilities |
| :--- | :--- | :--- |
| Platform storage & guards (recommended baseline) | `com.federis.edge:platform` | `AndroidFederisEdge`, Android Keystore-wrapped encrypted stores, device/bandwidth/thermal probes |
| Assistant, JSON & authorized tools | `com.federis.edge:assistant` | `EdgeAI`, typed JSON generation, sequential tool-call authorization, consented `ConversationMemory` |
| Model intake & device recommendations | `com.federis.edge:catalog` | Hugging Face catalog, SHA-256 `ModelProvisioner`, GGUF header checks, `ModelRecommender`, deployment review & handoff |
| Governed retrieval contracts | `com.federis.edge:rag` | Governed document indexing, chunk retrieval, and visual embedding interfaces |
| Encrypted SQLite vector & media search | `com.federis.edge:vector` | `AndroidVectorDatabase`, `AndroidLocalRag`, `DirectMediaSearch`, `AndroidSemanticMediaSearch` |
| Explicit opt-in cloud routing | `com.federis.edge:cloud` | HTTPS cloud broker requiring short-lived host credentials (no implicit fallback) |
| Governance contracts only (pure JVM) | `com.federis.edge:core` | `FederisEdge`, signed policy verification, guards, encrypted audit contracts |

If your application code directly uses coroutines, Gson, or annotations, declare them explicitly (optional; Federis already brings the reviewed versions):

```kotlin
dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("com.google.code.gson:gson:2.14.0")
    // If your own code references these directly:
    compileOnly("org.jetbrains:annotations:23.0.0")
    compileOnly("com.google.errorprone:error_prone_annotations:2.48.0")
}
```

Kotlin's Android plugin supplies `org.jetbrains.kotlin:kotlin-stdlib:2.4.0`; the JVM coroutines variant and BOM resolve through Gradle metadata. If your AGP setup requires an explicit R8 buildscript override for Kotlin 2.4, the tested setup pins `com.android.tools:r8:9.5.23` on the buildscript classpath (never as an app runtime dependency).

## Optional Gradle Version Catalog

Instead of repeating coordinates, import [third-party/android.versions.toml](../third-party/android.versions.toml) from `vendor/federis-edge/third-party/android.versions.toml` in `dependencyResolutionManagement`:

```kotlin
versionCatalogs {
    create("federis") {
        from(files("vendor/federis-edge/third-party/android.versions.toml"))
    }
}
```

Then reference the catalog aliases in your app's `dependencies`:

```kotlin
dependencies {
    implementation(federis.bundles.edge.minimal)
    // Optional modules:
    implementation(federis.edge.catalog)
    implementation(federis.edge.vector)
    // Optional direct references for app code:
    implementation(federis.coroutines.core)
    implementation(federis.gson)
}
```

`federis.bundles.edge.all` selects all seven modules. Version catalogs request versions rather than locking transitives—verify your resolved classpath whenever upgrading app dependencies:

```sh
./gradlew :app:dependencies --configuration releaseRuntimeClasspath
./gradlew :app:dependencyInsight --dependency kotlin-stdlib --configuration releaseRuntimeClasspath
```

Review any resolved version changes before shipping; do not force a downgrade without verifying compatibility. See [Gradle version catalogs](https://docs.gradle.org/current/userguide/version_catalogs.html).

## Android Manifest Permissions, Keystore & R8/ProGuard

- **No hidden SDK permissions:** Both `platform` and `vector` ship empty `<manifest />` files—the SDK merges zero permissions into your app automatically.
  - Add `<uses-permission android:name="android.permission.INTERNET" />` in your host app if using Hugging Face model downloads (`catalog`) or explicit cloud routes (`cloud`).
  - Add `<uses-permission android:name="android.permission.RECORD_AUDIO" />` (with runtime permission prompts) if your host app captures microphone audio for speech features.
- **Storage & Keystore:** `AndroidSecureStores` wraps store keys in Android Keystore and persists encrypted files under `noBackupFilesDir`. Device/battery/thermal probes require no special permissions.
- **R8 / ProGuard:** The SDK's public contracts require no extra reflection rules (see `packages/android/platform/consumer-rules.pro`). If your own app serializes Kotlin data classes through Gson with R8 minification enabled, retain your app's own DTO classes as usual.

## Swift / iOS: Single SwiftPM Package

Swift exposes a single library product (`FederisEdge`) built with **Swift 6** for **iOS 16+** and **macOS 13+**, with **zero external Swift package dependencies**—only Apple system frameworks (`Foundation`, `Security`, `CryptoKit`, `Darwin`).

### Option A: Local Package Checkout (recommended during development)
Clone or copy this repository into `vendor/federis-edge-sdk/` (the directory containing [`Package.swift`](../Package.swift)):
- **In Xcode:** `File → Add Package Dependencies… → Add Local…`, pick `vendor/federis-edge-sdk/`, add **`FederisEdge`** to your app target, and `import FederisEdge`.
- **In a host `Package.swift`:**
  ```swift
  // swift-tools-version: 6.0
  import PackageDescription

  let package = Package(
      name: "MyAppSupport",
      platforms: [.iOS(.v16), .macOS(.v13)],
      dependencies: [.package(path: "vendor/federis-edge-sdk")],
      targets: [
          .target(name: "MyAppSupport", dependencies: [
              .product(name: "FederisEdge", package: "federis-edge-sdk")
          ])
      ]
  )
  ```

### Option B: Remote SwiftPM Tag
In Xcode (`File → Add Package Dependencies…`), add `https://github.com/Federis-AI/federis-edge-community.git`, select exact version **`0.1.0`** (once published on GitHub), and add **`FederisEdge`**. See [Adding package dependencies in Xcode](https://developer.apple.com/documentation/xcode/adding-package-dependencies-to-your-app) and [Swift SDK guide](SWIFT.md) for `PrivacyInfo.xcprivacy` and container path rules.

## Minimal Initialization Wiring

After adding the dependencies, wire three things from your host app:
1. A **signed policy bundle** verified against your app's pinned public key (`authority`).
2. **Host identity/context** (`ContextResolver` on Android, `ScopedIdentityResolver` on Swift) and mandatory input/output **guards**.
3. Your chosen **inference adapter** (`LocalRuntime` on Android, `ScopedLocalProvider` on Swift) backing a separately provisioned engine (or an explicit `ScopedBrokerCloudProvider`).

<details>
<summary>Android (Kotlin) minimal wiring pattern</summary>

```kotlin
val edge = AndroidFederisEdge.initializeLocal(
    context = appContext,
    namespace = "assistant-main",
    feature = feature, // LocalFeature bound to your route/model
    signedPolicyBytes = verifiedPolicyBytes,
    pinnedKeys = mapOf("authority" to pinnedEd25519PublicKey),
    runtime = LocalRuntime { prompt, limits, sink ->
        // Invoke your independently provisioned runtime (e.g. llama.cpp / LiteRT)
        val output = myLocalEngine.run(prompt, maxTokens = limits.maxOutputTokens)
        sink.append(output.text)
        output.tokenCount
    },
    guards = mapOf("input" to inputGuard, "output" to outputGuard),
    contexts = ContextResolver { TrustedContext(Assurance.APP_ASSERTED, setOf("assistant"), setOf("internal")) }
)
val ai = EdgeAI(edge, Request("", purpose = "assistant", classification = "internal"))
```

See runnable examples in [`docs/examples/`](examples/) and the end-to-end sample app at [Federis-AI/federis-edge-sample-app](https://github.com/Federis-AI/federis-edge-sample-app).

</details>

<details>
<summary>Swift (iOS / macOS) minimal wiring pattern</summary>

```swift
let vault = try AppleKeychainVault(applicationNamespace: "com.example.app")
let stores = try await PlatformSecureStores.enroll(directory: appSupportDir, namespace: "assistant-main", vault: vault)
let verifier = try SwiftSignedPolicyVerifier(pinnedKeys: ["authority": pinnedPublicKeyDER], state: stores.policy, clock: SystemSwiftPolicyClock())

let edge = try await SignedLocalEdge.initialize(
    bundle: signedPolicyData,
    verifier: verifier,
    provider: myLocalProvider, // conforms to ScopedLocalProvider
    identity: myIdentityResolver, // conforms to ScopedIdentityResolver
    resources: myResourceProbe,   // conforms to ScopedResourceProbe
    guards: ["input": inputGuard, "output": outputGuard],
    audit: stores.audit
)
```

See the full Swift API map and `swift run edge-example` details in [SWIFT.md](SWIFT.md).

</details>

## Bringing Your Own Model Runtime or Cloud Provider

The SDK intentionally omits native inference engines, model weights, hosted cloud services, and third-party Swift packages. To connect a real runtime:

- Implement `LocalRuntime` / `ModelProvider` (Android) or `ScopedLocalProvider` (Swift) over an independently installed, version-pinned, license-reviewed runtime (such as `llama.cpp`, LiteRT, MLX, or Core ML).
- Review the exact runtime notices and each model's license terms independently—availability on Maven Central or Hugging Face does not imply redistribution approval.
- For working end-to-end integrations, see the [Android sample app](https://github.com/Federis-AI/federis-edge-sample-app), the [`llama.cpp` physical-device rollout harness](../tests/device/android-rollout/README.md), [`docs/examples/`](examples/), and [`packages/swift/Sources/EdgeExample/main.swift`](../packages/swift/Sources/EdgeExample/main.swift).
- Never embed signing private keys or static cloud API credentials in mobile binaries—use short-lived host-issued tokens via a backend token broker (`ScopedBrokerCloudProvider` / `com.federis.edge:cloud`). No implicit local-to-cloud fallback or automatic model download occurs without explicit configuration.
