plugins { kotlin("jvm"); application }
kotlin { jvmToolchain(17) }
dependencies { implementation(project(":assistant")) }
application { mainClass.set("com.federis.edge.ai.checks.ChecksKt") }

kotlin.sourceSets.getByName("main").kotlin.srcDir(rootProject.file("../../docs/examples/developer-api"))
