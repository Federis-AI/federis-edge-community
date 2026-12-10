plugins { id("com.android.library"); kotlin("android"); `maven-publish` }
android {
    namespace = "com.federis.edge.mlkit"
    compileSdk = 36
    publishing { singleVariant("release") { withSourcesJar() } }
    defaultConfig { minSdk = 26; targetSdk = 36 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
kotlin { jvmToolchain(17) }
// Held-out optional adapter: Google ML Kit is under Google's ML Kit terms, not the SDK's permissive set.
// Included only with -PfederisGeminiNano=true; core/catalog never depend on it.
dependencies {
    api(project(":core"))
    api(project(":catalog"))
    implementation("com.google.mlkit:genai-prompt:1.0.0-beta4")
}
publishing {
    publications { register<MavenPublication>("sdk") { afterEvaluate { from(components["release"]) }; pom { name.set("Federis Edge optional Android Gemini Nano adapter"); description.set("Optional ML Kit Prompt API (AICore Gemini Nano) LocalRuntime adapter. Held out of the developer preview; Google ML Kit terms apply separately.") } } }
    repositories { maven { name = "SdkBundle"; url = rootProject.layout.buildDirectory.dir("sdk-bundle/maven").get().asFile.toURI() } }
}
