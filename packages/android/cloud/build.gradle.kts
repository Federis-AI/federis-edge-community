plugins { kotlin("jvm"); `java-library`; `maven-publish` }
kotlin { jvmToolchain(17) }
dependencies { api(project(":core")) }

java { withSourcesJar() }
publishing {
    publications {
        create<MavenPublication>("sdk") {
            from(components["java"])
            pom {
                name.set("Federis Edge cloud")
                description.set("Federis Edge governed AI SDK development artifact; PolyForm-licensed; private review candidate.")
                url.set("https://github.com/Federis-AI/federis-edge-community")
            }
        }
    }
    repositories { maven { name = "SdkBundle"; url = rootProject.layout.buildDirectory.dir("sdk-bundle/maven").get().asFile.toURI() } }
}
