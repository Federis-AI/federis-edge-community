pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal {
            // The verification metadata pins this Kotlin JVM marker from Maven Central.
            content { excludeModule("org.jetbrains.kotlin.jvm", "org.jetbrains.kotlin.jvm.gradle.plugin") }
        }
    }
}
dependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); mavenCentral() } }
rootProject.name = "FederisEdgeAndroid"
include(":core", ":platform", ":cloud", ":checks")

include(":catalog", ":rag", ":vector")
check(providers.gradleProperty("federisApacheAlpha").orNull != "true" && providers.gradleProperty("federisCommunityAlpha").orNull != "true") { "Historical alpha candidates are retired; use -PfederisDeveloperPreview=true." }
include(":assistant", ":assistant-checks")
if (providers.gradleProperty("federisDeveloperPreview").orNull != "true") include(":litert")
// Held-out optional Gemini Nano (Google ML Kit) adapter; never part of the default preview build.
if (providers.gradleProperty("federisGeminiNano").orNull == "true") include(":mlkit")
