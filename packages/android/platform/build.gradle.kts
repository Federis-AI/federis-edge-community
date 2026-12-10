plugins { id("com.android.library"); kotlin("android"); `maven-publish` }
android {
    namespace = "com.federis.edge.android"
    compileSdk = 36
    publishing { singleVariant("release") { withSourcesJar() } }
    defaultConfig { testInstrumentationRunner = "com.federis.edge.android.PlatformChecks"; minSdk = 26; targetSdk = 36; consumerProguardFiles("consumer-rules.pro") }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
kotlin { jvmToolchain(17) }
dependencies { api(project(":core")) }

publishing {
    publications {
        register<MavenPublication>("sdk") {
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("Federis Edge platform")
                description.set("Federis Edge development SDK; optional native-runtime exceptions documented separately.")
                url.set("https://github.com/Federis-AI/federis-edge-community")
            }
        }
    }
    repositories { maven { name = "SdkBundle"; url = rootProject.layout.buildDirectory.dir("sdk-bundle/maven").get().asFile.toURI() } }
}
