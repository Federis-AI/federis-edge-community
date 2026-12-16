# Third-Party Dependencies

Federis Edge keeps third-party surface area minimal and bundles **no** native inference engines or model weights.

- **Android (`packages/android/`):** Resolves 7 reviewed Apache-2.0 / BSD-3-Clause / scoped BSL-1.0 JVM/Android artifacts (`kotlin-stdlib`, `kotlinx-coroutines-*`, `annotations`, `gson`, `error_prone_annotations`) via Maven metadata. Nothing is vendored as source/binaries outside the official Gradle wrapper (`8.14.3`).
- **Swift (`Package.swift`):** Declares **zero** external Swift package dependencies (uses Apple system frameworks only).

See [third-party/README.md](third-party/README.md) for the authoritative coordinate inventory, exact license texts, and component reviews (including [third-party/kotlin-stdlib-NOTICE.md](third-party/kotlin-stdlib-NOTICE.md)), and [docs/DEPENDENCY_INTEGRATION.md](docs/DEPENDENCY_INTEGRATION.md) for Gradle/SwiftPM installation instructions.
