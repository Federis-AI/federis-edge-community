plugins { kotlin("jvm") version "2.4.0" }
kotlin { jvmToolchain(17) }
val sdk = "../../../packages/android"
dependencies {
    implementation(files("$sdk/core/build/libs/core-0.1.0-preview.5.jar", "$sdk/catalog/build/libs/catalog-0.1.0-preview.5.jar"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("com.google.code.gson:gson:2.14.0")
}
// Compile the consented-handoff example from the SDK branch unchanged, so it runs on the device too.
kotlin.sourceSets.getByName("main").kotlin.srcDir("../../../docs/examples/deployment-api")
tasks.register<Copy>("runtimeJars") { from(configurations.runtimeClasspath); into(layout.buildDirectory.dir("runtime-jars")) }
