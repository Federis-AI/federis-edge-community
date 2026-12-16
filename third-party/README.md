# Third-party dependencies and license notices

Federis Edge first-party code uses [PolyForm Small Business 1.0.0](../LICENSE) with [additional personal and independent developer permissions](../ADDITIONAL_PERMISSIONS.md) from AI Arsenal Private Limited (see [LICENSING.md](../LICENSING.md) and [NOTICE](../NOTICE)). Third-party software remains under its respective license. This directory centralizes attribution, version coordinates, upstream references, and integration instructions; it does **not** contain vendor library binaries or model weights. The official Gradle wrapper is separately located at `packages/android/gradle/wrapper/` in the source snapshot. Gradle resolves Maven dependencies using the SDK's POM/module metadata. The Swift SDK (`FederisEdge`) resolves no external Swift packages.

## Android runtime dependency inventory

| Coordinate | Version | Pulled by | Declared license / review status |
| :--- | :--- | :--- | :--- |
| `org.jetbrains.kotlin:kotlin-stdlib` | `2.4.0` | All modules | Apache-2.0 declared; includes BSD-3-Clause and BSL-1.0 components. The BSL-1.0 review covers only the components in this exact JAR (`ccb14ff8...86b1c`). [Attribution](kotlin-stdlib-NOTICE.md) |
| `org.jetbrains.kotlinx:kotlinx-coroutines-core` | `1.10.2` | `core` (transitive to all) | [Apache-2.0](https://github.com/Kotlin/kotlinx.coroutines/blob/1.10.2/LICENSE.txt); selects JVM variant |
| `org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm` | `1.10.2` | `core` (transitive to all) | [Apache-2.0](https://github.com/Kotlin/kotlinx.coroutines/blob/1.10.2/LICENSE.txt) |
| `org.jetbrains.kotlinx:kotlinx-coroutines-bom` | `1.10.2` | `core` (transitive to all) | [Apache-2.0](https://github.com/Kotlin/kotlinx.coroutines/blob/1.10.2/LICENSE.txt); metadata |
| `org.jetbrains:annotations` | `23.0.0` | `core` / Kotlin transitive | [Apache-2.0](https://github.com/JetBrains/java-annotations/blob/23.0.0/LICENSE.txt) |
| `com.google.code.gson:gson` | `2.14.0` | `assistant`, `catalog` | [Apache-2.0](https://github.com/google/gson/blob/gson-parent-2.14.0/LICENSE) |
| `com.google.errorprone:error_prone_annotations` | `2.48.0` | `gson` (`assistant`, `catalog`) | [Apache-2.0](https://github.com/google/error-prone/blob/v2.48.0/COPYING) |

Retained license texts in this directory: [Apache-2.0.txt](Apache-2.0.txt), [BSD-3-Clause-ThreeTenBP.txt](BSD-3-Clause-ThreeTenBP.txt), [BSL-1.0.txt](BSL-1.0.txt), [kotlin-guava-LICENSE.txt](kotlin-guava-LICENSE.txt), and [kotlin-gwt-LICENSE.txt](kotlin-gwt-LICENSE.txt). These notices document the reviewed artifacts, not blanket approval of other releases or optional runtimes. Keep applicable upstream notices when redistributing a host application. The BSL-1.0 review covers only the pinned Kotlin JVM JAR and the functions listed in [kotlin-stdlib-NOTICE.md](kotlin-stdlib-NOTICE.md).

In CI and Gradle builds, `verifyRuntimeDependencies` (`./gradlew -PfederisDeveloperPreview=true verifySdk`) enforces this exact seven-coordinate allowlist and the pinned `kotlin-stdlib` JAR SHA-256, and `scripts/check_preview_advisories.py` checks these public coordinates against OSV advisories.

## Build tools and platform APIs

- Official Gradle wrapper `8.14.3` (Apache-2.0, [checksums](https://gradle.org/release-checksums/)); its JAR retains the embedded license and the original launcher script headers. The full Gradle distribution is downloaded separately.
- Kotlin Gradle plugin `2.4.0`, Android Gradle Plugin `8.13.0`, R8 `9.5.23` in the tested configuration, JDK 17, Android SDK 36. These are separately obtained development tools, not runtime packages distributed inside Federis Edge. See [Android's Kotlin compatibility table](https://developer.android.com/build/kotlin-support).
- Swift 6 / Xcode with `iOS 16+` and `macOS 13+` declared deployment targets. `Foundation`, `Security`, `CryptoKit`, and `Darwin` are Apple system APIs, not vendored frameworks. Use platform tools under their own applicable terms. No Apple or Android SDK binaries are included.

## How to integrate

Use [the dependency integration guide](../docs/DEPENDENCY_INTEGRATION.md). [android.versions.toml](android.versions.toml) provides an optional Gradle version catalog pinning `edge = "0.1.0"` alongside the reviewed dependency coordinates (it is not a dependency bundle). Most Android apps need only `platform` and `assistant`; Gradle resolves transitive dependencies automatically. Host apps can declare direct dependencies on Kotlin coroutines, Gson, or annotations if application code calls them directly.

LiteRT, ML Kit, `llama.cpp`, other inference engines, native libraries, and model weights are not included or cleared for redistribution. Model discovery does not grant model rights. Use independently acquired compatible host adapters only after reviewing their exact versions, licenses, and model terms; no mandatory backend or runtime download is introduced by this SDK.
