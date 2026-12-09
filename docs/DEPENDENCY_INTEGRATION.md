# Integrate Federis Edge in your app

The runtime-independent SDK is source-available under PolyForm Small Business 1.0.0 with additional personal and developer permissions. Uses outside these grants require separate commercial rights. Build Android from the tagged source and use the exact tag for Swift Package Manager. [Developer Preview source](https://github.com/Federis-AI/federis-edge-community/releases/tag/0.1.0-preview.5) · [Third-party notices](../third-party/README.md)

## Android: two dependencies to get started

Use JDK 17, Gradle 8.14.3, Kotlin 2.4.0, compile SDK 36 and min SDK 26 in the tested configuration. Kotlin 2.4 requires compatible D8/R8 (at least R8 9.1.29); the included starter uses AGP 8.13.0 with R8 9.5.23. See [Android's Kotlin compatibility table](https://developer.android.com/build/kotlin-support).

1. From the tagged source, run `./gradlew -PfederisDeveloperPreview=true bundleSdk` in `packages/android`. Copy `packages/android/build/developer-preview-5/sdk-bundle/maven/` into `vendor/federis-edge/maven/` in your app project. Keep the Maven metadata and the source release's `third-party/` notices with the integration.
2. In the root `settings.gradle.kts`, add the local repository to your existing dependency resolution configuration. Keep plugin repositories in `pluginManagement` separate.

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

In your app module's `build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.federis.edge:platform:0.1.0-preview.5")
    implementation("com.federis.edge:assistant:0.1.0-preview.5")
}
```

Gradle resolves `core`, Kotlin and coroutines automatically; the assistant also resolves Gson and its annotation dependency. Do not copy JARs by hand or disable transitive dependency resolution. Add feature modules only when needed:

| Feature | Dependency (`0.1.0-preview.5` for each) |
| --- | --- |
| Model discovery and intake | `com.federis.edge:catalog` |
| Governed retrieval with host embeddings | `com.federis.edge:rag` |
| Protected local vector database | `com.federis.edge:vector` |
| Explicit cloud broker | `com.federis.edge:cloud` |
| Governance contracts only | `com.federis.edge:core` |

If your own application uses coroutines or Gson directly, explicitly declare its direct dependencies (optional; Federis already brings the versions it requires):

```kotlin
dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("com.google.code.gson:gson:2.14.0")
    // If your own code uses the annotations:
    compileOnly("org.jetbrains:annotations:23.0.0")
    compileOnly("com.google.errorprone:error_prone_annotations:2.48.0")
}
```

Kotlin's Android plugin supplies the standard library (`org.jetbrains.kotlin:kotlin-stdlib:2.4.0`); the JVM coroutines variant and BOM resolve through metadata. The version catalog below includes all these coordinates for teams managing their own dependencies. If your AGP version needs a separate R8 override for Kotlin 2.4, the tested standalone starter pins `com.android.tools:r8:9.5.23` in its buildscript classpath. Use a compatible AGP/R8 combination rather than adding R8 as an app runtime dependency.

## Optional Gradle version catalog

Rather than repeating coordinates, import the supplied [android.versions.toml](../third-party/android.versions.toml) in the existing `dependencyResolutionManagement` block:

```kotlin
versionCatalogs {
    create("federis") {
        from(files("vendor/federis-edge/third-party/android.versions.toml"))
    }
}
```

Then use these aliases in the app's dependencies block:

```kotlin
dependencies {
    implementation(federis.bundles.edge.minimal)
    // Optional features:
    implementation(federis.edge.catalog)
    implementation(federis.edge.vector)
    // Only if your own app code calls the library directly:
    implementation(federis.coroutines.core)
    implementation(federis.gson)
}
```

The catalog also defines `federis.bundles.edge.all` used by the included starter. Version catalogs provide requested versions, not enforced transitive locks. Check your app's actual resolution, especially if it already uses Kotlin or Gson:

```sh
./gradlew :app:dependencies --configuration releaseRuntimeClasspath
./gradlew :app:dependencyInsight --dependency kotlin-stdlib --configuration releaseRuntimeClasspath
```

Review changes to resolved versions before deployment; do not force a downgrade just to match the preview. See [Gradle catalogs](https://docs.gradle.org/current/userguide/version_catalogs.html). To try the supplied standalone example instead, open the extracted `starter/` folder in Android Studio or run `gradle -p starter assembleDebug assembleRelease lintRelease verifyRuntimeDependencies` with the tested Gradle version. Its fake provider works without a model download.

## Swift / iOS: one Swift package, no third-party packages

Extract the combined source archive into `vendor/federis-edge-sdk/` (the folder containing `Package.swift`). In Xcode, select File → Add Package Dependencies → Add Local, choose this folder, add the **FederisEdge** library product to the app target, and `import FederisEdge`. Use Swift 6, iOS 16+; macOS 13+ is also a declared target. The mobile target uses system frameworks rather than vendored libraries.

For a host Swift package, use the local path relative to its `Package.swift`:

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

For a remote package, add `https://github.com/Federis-AI/federis-edge-community.git` in Xcode, select the exact version `0.1.0-preview.5` and add the `FederisEdge` product. Review your app's privacy manifest and App Store requirements before distribution. [Xcode package integration](https://developer.apple.com/documentation/xcode/adding-package-dependencies-to-your-app)

## Bringing your own model runtime or cloud provider

The SDK does not package a native engine, weights, cloud service, or external Swift package. A host can implement the SDK's provider interface over an independently installed, version-pinned and appropriately licensed runtime. Review the exact runtime's component notices and the model's terms separately before selecting a dependency. Do not infer approval from availability on Maven Central or Hugging Face. Native dependencies such as LiteRT or llama.cpp are intentionally not given a default install one-liner: the held redistribution and development-only reviews do not authorize them for the public SDK. Start with the included deterministic example, then provide a governed host adapter with explicit grants, context, policy, guards and audit.

Reference the sample Kotlin files under `docs/examples/` and, in the combined source snapshot, the Swift guide and `swift run edge-example`. Do not put cloud provider secrets in the app; use the host credential callback and a backend token broker for production cloud access. No implicit local-to-cloud fallback or automatic model download is introduced by these installation snippets.
