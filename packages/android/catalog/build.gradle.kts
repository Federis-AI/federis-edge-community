plugins { kotlin("jvm"); `maven-publish` }
kotlin { jvmToolchain(17) }
kotlin.sourceSets.getByName("main").kotlin.srcDir(if(rootProject.findProject(":litert")!=null) "src/development/kotlin" else "src/preview/kotlin")
dependencies { api(project(":core")); implementation("com.google.code.gson:gson:2.14.0") }
java { withSourcesJar() }
publishing {
    publications { register<MavenPublication>("sdk") { from(components["java"]); pom { name.set("Federis Edge optional model catalog"); description.set("Explicit host model discovery and provisioning; no inference or bundled weights.") } } }
    repositories { maven { name = "SdkBundle"; url = rootProject.layout.buildDirectory.dir("sdk-bundle/maven").get().asFile.toURI() } }
}
