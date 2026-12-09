# Third-party dependencies and license notices

Federis Edge first-party code uses PolyForm Small Business with additional personal/developer permissions from AI Arsenal Private Limited. Third-party software remains under its respective license. This directory centralizes attribution, version coordinates, upstream references and integration instructions; it does **not** contain vendor library binaries or model weights. The official Gradle wrapper is separately located at `packages/android/gradle/wrapper/` in the source snapshot. Gradle resolves Maven dependencies using the SDK's POM/module metadata. The Swift SDK resolves no external Swift packages.

## Android runtime dependency inventory

| Coordinate | Version | Declared license / review status |
| --- | --- | --- |
| `org.jetbrains.kotlin:kotlin-stdlib` | 2.4.0 | Apache-2.0 declared; includes BSD-3-Clause and BSL-1.0 components. **Exact reviewed BSL component exception approved 3 December 2026**. [Attribution](kotlin-stdlib-NOTICE.md) |
| `org.jetbrains.kotlinx:kotlinx-coroutines-core` | 1.10.2 | [Apache-2.0](https://github.com/Kotlin/kotlinx.coroutines/blob/1.10.2/LICENSE.txt); selects JVM variant |
| `org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm` | 1.10.2 | [Apache-2.0](https://github.com/Kotlin/kotlinx.coroutines/blob/1.10.2/LICENSE.txt) |
| `org.jetbrains.kotlinx:kotlinx-coroutines-bom` | 1.10.2 | [Apache-2.0](https://github.com/Kotlin/kotlinx.coroutines/blob/1.10.2/LICENSE.txt); metadata |
| `org.jetbrains:annotations` | 23.0.0 | [Apache-2.0](https://github.com/JetBrains/java-annotations/blob/23.0.0/LICENSE.txt) |
| `com.google.code.gson:gson` | 2.14.0 | [Apache-2.0](https://github.com/google/gson/blob/gson-parent-2.14.0/LICENSE) |
| `com.google.errorprone:error_prone_annotations` | 2.48.0 | [Apache-2.0](https://github.com/google/error-prone/blob/v2.48.0/COPYING) |

See [Apache-2.0.txt](Apache-2.0.txt), [BSD-3-Clause-ThreeTenBP.txt](BSD-3-Clause-ThreeTenBP.txt) and [BSL-1.0.txt](BSL-1.0.txt). These notices document the reviewed artifacts, not blanket approval of other releases or optional runtimes. Keep applicable upstream notices when redistributing a host application. The project policy remains Apache-2.0/MIT/BSD only unless an exact exception is explicitly authorized. The narrow owner approval applies only to the pinned Kotlin JVM JAR and reviewed functions; see attribution. No blanket authorization.

## Build tools and platform APIs

- Official Gradle wrapper 8.14.3, Apache-2.0, [checksum](https://gradle.org/release-checksums/); its JAR retains the embedded license and the original launcher script headers. The general Gradle distribution is downloaded separately.
- Kotlin Gradle plugin 2.4.0, Android Gradle Plugin 8.13.0, R8 9.5.23 for the tested starter, JDK 17, Android SDK 36. These are separately obtained development tools, not runtime packages distributed inside Federis Edge. [Kotlin compatibility](https://developer.android.com/build/kotlin-support).
- Swift 6 / Xcode; iOS 16+ and macOS 13+ declared deployment targets. Foundation, Security, CryptoKit and Darwin are system APIs, not vendored frameworks. Use platform tools under their own applicable terms. No Apple or Android SDK binaries are included.

## How to integrate

Use [the integration guide](../docs/DEPENDENCY_INTEGRATION.md). [android.versions.toml](android.versions.toml) is an optional Gradle catalog for the precise SDK and dependency versions, not a dependency bundle. Most apps need just platform and assistant; Gradle automatically resolves the relevant transitive dependencies. Host apps can add a direct dependency if they directly call that library's APIs. Do not add all libraries manually unless needed.

LiteRT, ML Kit, llama.cpp, other inference engines, native libraries, and model weights are not included or cleared for redistribution. Model discovery does not grant model rights. Use independently acquired compatible host adapters only after reviewing their exact versions, licenses and model terms; no mandatory backend or runtime download is introduced by this SDK.
