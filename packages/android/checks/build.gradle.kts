plugins { kotlin("jvm"); application }
kotlin { jvmToolchain(17) }
dependencies { implementation(project(":core")); implementation(project(":cloud")); implementation(project(":catalog")); implementation(project(":rag")) }
application { mainClass.set("com.federis.edge.checks.ChecksKt") }
kotlin.sourceSets.getByName("main").kotlin.srcDir(rootProject.file("../../docs/examples/rag-api"))
kotlin.sourceSets.getByName("main").kotlin.srcDir(rootProject.file("../../docs/examples/media-api"))
kotlin.sourceSets.getByName("main").kotlin.srcDir(rootProject.file("../../docs/examples/evaluation-api"))
kotlin.sourceSets.getByName("main").kotlin.srcDir(rootProject.file("../../docs/examples/deployment-api"))
// The optional LiteRT artifact-review validator is pure JVM code; compile its actual source for
// deterministic local verification without linking any Android or native runtime binary.
if(rootProject.findProject(":litert")!=null) {
    kotlin.sourceSets.getByName("main").kotlin.srcDir(project(":litert").file("src/main/kotlin/com/federis/edge/litert/review"))
    kotlin.sourceSets.getByName("main").kotlin.srcDir("src/development/kotlin")
} else kotlin.sourceSets.getByName("main").kotlin.srcDir("src/preview/kotlin")

tasks.named<JavaExec>("run") { args(rootProject.file("../../tests/fixtures/governance.tsv").absolutePath) }
