plugins {
    kotlin("jvm") version "2.4.0" apply false
    kotlin("android") version "2.4.0" apply false
    id("com.android.library") version "8.13.0" apply false
    id("com.android.application") version "8.13.0" apply false
}

check(providers.gradleProperty("federisApacheAlpha").orNull != "true" && providers.gradleProperty("federisCommunityAlpha").orNull != "true") { "Historical alpha candidates are retired; use -PfederisDeveloperPreview=true." }
val developerPreview = providers.gradleProperty("federisDeveloperPreview").orNull == "true"
val modules = listOf("core", "platform", "cloud", "catalog", "rag", "vector", "assistant") +
    if (developerPreview) emptyList() else listOf("litert")
// Opt-in only: Google ML Kit terms apply separately; excluded from the API baseline and default bundle.
val geminiNano = providers.gradleProperty("federisGeminiNano").orNull == "true"
if (developerPreview) {
    layout.buildDirectory.set(layout.projectDirectory.dir("build/developer-preview-5"))
}
allprojects {
    group = "com.federis.edge"
    version = if (developerPreview) "0.1.0-preview.5" else "0.1.0-dev"
}

run {
    subprojects {
        val releaseNotices = rootProject.file("../..")
        plugins.withId("maven-publish") {
            extensions.configure<PublishingExtension> {
                publications.withType<MavenPublication>().configureEach {
                    pom {
                        url.set("https://github.com/Federis-AI/federis-edge-community")
                        licenses {
                            license {
                                name.set("PolyForm Small Business License 1.0.0")
                                url.set("https://polyformproject.org/licenses/small-business/1.0.0")
                                comments.set("SPDX: PolyForm-Small-Business-1.0.0; embedded LICENSE and additional personal/developer grant; separate commercial rights outside grants. Publication held.")
                            }
                        }
                    }
                }
            }
            if (developerPreview) afterEvaluate {
                extensions.configure<PublishingExtension> {
                    publications.withType<MavenPublication>().configureEach {
                        pom.description.set("Federis Edge runtime-independent Android SDK developer preview")
                    }
                }
            }
        }
        tasks.withType<org.gradle.api.tasks.bundling.Jar>().configureEach {
            from(releaseNotices) {
                include("LICENSE", "NOTICE", "ADDITIONAL_PERMISSIONS.md", "third-party/*.txt", "third-party/*.md", "third-party/android.versions.toml")
                into("META-INF/federis-edge/${project.name}")
            }
        }
        tasks.withType<org.gradle.api.tasks.bundling.Zip>().matching { it.name == "bundleReleaseAar" }.configureEach {
            from(releaseNotices) {
                include("LICENSE", "NOTICE", "ADDITIONAL_PERMISSIONS.md", "third-party/*.txt", "third-party/*.md", "third-party/android.versions.toml")
                into("META-INF/federis-edge/${project.name}")
            }
        }
    }
}

val verifyRuntimeDependencies = tasks.register("verifyRuntimeDependencies") {
    doLast {
        val approved = setOf(
            "org.jetbrains.kotlin:kotlin-stdlib:2.4.0",
            "org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.10.2",
            "org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2",
            "org.jetbrains.kotlinx:kotlinx-coroutines-bom:1.10.2",
            "org.jetbrains:annotations:23.0.0"
        )
        val resolved = mutableSetOf<String>()
        for ((module, configuration) in listOf("assistant" to "runtimeClasspath", "core" to "runtimeClasspath", "cloud" to "runtimeClasspath", "platform" to "releaseRuntimeClasspath", "catalog" to "runtimeClasspath", "rag" to "runtimeClasspath", "vector" to "releaseRuntimeClasspath")) {
            val graph = project(":$module").configurations.getByName(configuration).incoming.resolutionResult
            val allowed = if (module in setOf("catalog", "assistant")) approved + setOf("com.google.code.gson:gson:2.14.0", "com.google.errorprone:error_prone_annotations:2.48.0") else approved
            val moduleIds = graph.allComponents.mapNotNull {
                (it.id as? org.gradle.api.artifacts.component.ModuleComponentIdentifier)?.let { id -> "${id.group}:${id.module}:${id.version}" }
            }.toSet()
            check((moduleIds - allowed).isEmpty()) { "Unreviewed dependencies in $module: ${moduleIds - allowed}" }

            graph.allDependencies.forEach {
                if (it is org.gradle.api.artifacts.result.UnresolvedDependencyResult) throw GradleException("Unresolved runtime dependency", it.failure)
            }
            graph.allComponents.forEach {
                val id = it.id
                if (id is org.gradle.api.artifacts.component.ModuleComponentIdentifier) resolved.add("${id.group}:${id.module}:${id.version}")
            }
        }
        val unknown = resolved - approved - setOf("com.google.code.gson:gson:2.14.0", "com.google.errorprone:error_prone_annotations:2.48.0")
        check(unknown.isEmpty()) { "Unreviewed runtime dependencies: $unknown. Review licenses before adding them." }
        // Owner approved only the exact JVM JAR and reviewed Boost-derived math component, not BSL generally.
        val kotlinJar = configurations.detachedConfiguration(dependencies.create("org.jetbrains.kotlin:kotlin-stdlib:2.4.0@jar"))
            .apply { isTransitive = false }.singleFile
        val kotlinSha = java.security.MessageDigest.getInstance("SHA-256").digest(kotlinJar.readBytes()).joinToString("") { "%02x".format(it) }
        check(kotlinSha == "ccb14ff83fabcb11458b798dbc9824748ccdffeec79c9aba789e6ed1cda86b1c") { "Kotlin stdlib artifact differs from exact BSL component approval" }
        val report = layout.buildDirectory.file("reports/runtime-dependencies.txt").get().asFile
        report.parentFile.mkdirs(); report.writeText(resolved.sorted().joinToString("\n", postfix = "\n"))
        println("PASS: runtime dependencies match reviewed coordinates and exact Kotlin Stdlib JVM component license exception")
    }
}
tasks.register("verifySdk") {
    dependsOn(verifyRuntimeDependencies, "verifyBinaryApi", ":checks:run", ":platform:assembleRelease", ":platform:assembleAndroidTest", ":platform:lintRelease", ":catalog:jar", ":rag:jar", ":vector:assembleRelease", ":vector:assembleAndroidTest", ":vector:lintRelease")
    dependsOn(":assistant-checks:run")
    if (!developerPreview) dependsOn(":litert:verifyHeldRuntimeArtifact", ":litert:lintRelease", ":litert:assembleRelease", ":litert:assembleDebugAndroidTest")
    if (geminiNano) dependsOn(":mlkit:assembleRelease", ":mlkit:lintRelease")
}
tasks.register<Exec>("verifyBinaryApi") {
    dependsOn(modules.map { ":$it:publishSdkPublicationToSdkBundleRepository" })
    workingDir(rootProject.projectDir)
    commandLine("python3", "../../scripts/check_android_api.py", "--bundle", layout.buildDirectory.dir("sdk-bundle").get().asFile.absolutePath)
    if (developerPreview) args("--runtime-independent")
}
tasks.register("check") { dependsOn("verifySdk") }

// Filesystem-only packaging; nothing is uploaded to a registry.
tasks.register("bundleSdk") {
    dependsOn("verifySdk")
    dependsOn(modules.map { ":$it:publishSdkPublicationToSdkBundleRepository" })
    if (geminiNano) dependsOn(":mlkit:publishSdkPublicationToSdkBundleRepository")
}
