plugins { kotlin("jvm"); `java-library`; `maven-publish` }
kotlin { jvmToolchain(17) }
dependencies { api(project(":core")) }
java { withSourcesJar() }
publishing {
    publications { register<MavenPublication>("sdk") { from(components["java"]); pom { name.set("Federis Edge optional local RAG"); description.set("Governed offline document retrieval with host-supplied local embedding and SLM adapters.") } } }
    repositories { maven { name = "SdkBundle"; url = rootProject.layout.buildDirectory.dir("sdk-bundle/maven").get().asFile.toURI() } }
}
