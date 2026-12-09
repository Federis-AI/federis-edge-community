plugins { kotlin("jvm"); `maven-publish` }
kotlin { jvmToolchain(17) }
dependencies { api(project(":core")); implementation("com.google.code.gson:gson:2.14.0") }
java { withSourcesJar() }
publishing {
    publications { register<MavenPublication>("sdk") { from(components["java"]); pom { name.set("Federis Edge developer AI API"); description.set("Generation, validated objects and authorized tool calls over the governed coordinator.") } } }
    repositories { maven { name = "SdkBundle"; url = rootProject.layout.buildDirectory.dir("sdk-bundle/maven").get().asFile.toURI() } }
}
