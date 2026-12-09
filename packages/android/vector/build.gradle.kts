plugins { id("com.android.library"); kotlin("android"); `maven-publish` }
android {
    namespace = "com.federis.edge.vector"
    compileSdk = 36
    publishing { singleVariant("release") { withSourcesJar() } }
    defaultConfig { testInstrumentationRunner = "com.federis.edge.vector.VectorDatabaseChecks"; minSdk = 26; targetSdk = 36; consumerProguardFiles("consumer-rules.pro") }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
kotlin { jvmToolchain(17) }
dependencies { api(project(":core")); api(project(":rag")); implementation(project(":platform")) }
publishing {
    publications { register<MavenPublication>("sdk") { afterEvaluate { from(components["release"]) }; pom { name.set("Federis Edge optional Android local vector database"); description.set("Managed encrypted SQLite-backed collections with bounded exact vector search. No bundled SQLite engine or vector extension.") } } }
    repositories { maven { name = "SdkBundle"; url = rootProject.layout.buildDirectory.dir("sdk-bundle/maven").get().asFile.toURI() } }
}
