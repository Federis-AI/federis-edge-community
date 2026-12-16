package com.federis.edge.checks

import com.federis.edge.*
import com.federis.edge.catalog.*
import kotlinx.coroutines.*
import java.io.*
import java.nio.file.Files
import java.security.MessageDigest

private class Response(override val status: Int = 200, override val body: InputStream,
                       private val headers: Map<String, String> = emptyMap()) : HubResponse {
    override fun header(name: String) = headers.entries.firstOrNull { it.key.equals(name, true) }?.value
    override fun close() = body.close()
}
private class Transport(var handler: (String, Map<String, String>) -> HubResponse) : HubTransport {
    var calls = 0
    override fun open(url: String, headers: Map<String, String>): HubResponse { calls++; return handler(url, headers) }
}
private suspend fun catalogFails(reason: CatalogReason, operation: suspend () -> Unit) {
    try { operation(); error("Expected $reason") } catch (e: CatalogException) { check(e.reason == reason) }
}
suspend fun catalogChecks(): Int {
    var count = 0
    suspend fun test(name: String, operation: suspend () -> Unit) { operation(); count++; println("PASS catalog $name") }
    val bytes = ByteArray(4096) { (it % 127).toByte() }
    val hash = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    val artifact = ModelArtifact("publisher/model", "a".repeat(40), "model.litertlm", bytes.size.toLong(), hash, "mit", false,
        setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
    val consent = ModelDownloadConsent(true, true, artifact.repository, artifact.revision, hash, "mit")
    val device = DeviceHardware(8, listOf("arm64-v8a"), 8L shl 30, 5L shl 30, 0x30000, "Test GPU", "Test chip")
    val detail = """{"id":"publisher/model","sha":"${artifact.revision}","gated":false,"pipeline_tag":"text-generation","cardData":{"license":"mit"},"siblings":[{"rfilename":"model.litertlm","size":4096,"lfs":{"sha256":"$hash","size":4096}}]}"""
    test("GGUF intake pins bytes and gates host runtime before loading") {
        val dir = Files.createTempDirectory("gguf-check").toFile()
        try {
            val fixture = java.nio.ByteBuffer.allocate(128).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply { put("GGUF".toByteArray()); putInt(3); putLong(1); putLong(1) }.array()
            fun artifactFor(content: ByteArray, name: String = "fixture.gguf") = artifact.copy(filename=name,sizeBytes=content.size.toLong(),sha256=MessageDigest.getInstance("SHA-256").digest(content).joinToString("") { "%02x".format(it) })
            val file=File(dir,"fixture.gguf").apply { writeBytes(fixture) }; val model=artifactFor(fixture); val downloaded=DownloadedModel(model,file)
            check(GgufModels.inspect(downloaded)==GgufHeader(3,1,1))
            val modelConsent=ModelDownloadConsent(false,true,model.repository,model.revision,model.sha256,model.license)
            val review=GgufHostReview("fixture-runtime","f".repeat(64),setOf("mit"),"test-only",true)
            var loads=0; var closed=false
            val loader=LocalModelLoader { configuration -> loads++; check(configuration.backend==Accelerator.CPU && configuration.runtimeId==review.runtimeId); object:ManagedLocalRuntime { override suspend fun generate(input:String,limits:Limits,output:OutputSink):Int { output.append("fixture"); return 1 }; override suspend fun close() { closed=true } } }
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED) { GgufModels.configureCpu(downloaded,device,modelConsent,review.copy(approved=false),loader) }
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED) { GgufModels.configureCpu(downloaded,device,modelConsent,review.copy(componentLicenses=setOf("unicode-3.0")),loader) }
            val exceptionReview=GgufHostReview(LlamaDevelopmentApproval.runtimeId,"f".repeat(64),LlamaDevelopmentApproval.componentLicenses,LlamaDevelopmentApproval.reviewReference,true)
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED) { GgufModels.configureCpu(downloaded,device,modelConsent,exceptionReview,loader) }
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED) { GgufModels.configureApprovedLlamaDevelopmentCpu(downloaded,device,modelConsent,exceptionReview,loader) } // exact reviewed Qwen only
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED) { GgufModels.configureCpu(downloaded,device,modelConsent.copy(sha256="0".repeat(64)),review,loader) }
            catalogFails(CatalogReason.INSUFFICIENT_MEMORY) { GgufModels.configureCpu(downloaded,device.copy(availableRamBytes=1),modelConsent,review,loader) }
            val bad=fixture.copyOf().apply { this[0]=0 }; file.writeBytes(bad)
            catalogFails(CatalogReason.INTEGRITY_FAILED) { GgufModels.configureCpu(downloaded,device,modelConsent,review,loader) }
            catalogFails(CatalogReason.INTEGRITY_FAILED) { GgufModels.inspect(DownloadedModel(artifactFor(bad),file)) }
            check(loads==0); file.writeBytes(fixture)
            catalogFails(CatalogReason.UNSUPPORTED_RUNTIME) { GgufModels.inspect(DownloadedModel(artifactFor(fixture,"fixture-00001-of-00002.gguf"),file)) }
            val configured=GgufModels.configureCpu(downloaded,device,modelConsent,review,loader); check(loads==1 && configured.provider.descriptor.modelId==model.identity); configured.runtime.close(); check(closed)
        } finally { dir.deleteRecursively() }
    }
    test("GGUF additional exact artifacts preserve pinned CPU build and reject altered inventory") {
        val dir=Files.createTempDirectory("gguf-candidate-check").toFile()
        try {
            val candidates=LlamaDevelopmentApproval.reviewedArtifacts; check(candidates.size==4 && candidates.map{it.sha256}.distinct().size==4 && candidates.all{it.license=="apache-2.0"})
            var loads=0; val loader=LocalModelLoader { loads++;error("missing model must not load") }
            val a=SmolLmGguf.instruct360mQ8;val d=DownloadedModel(a,File(dir,"missing.gguf"));val consent=ModelDownloadConsent(false,true,a.repository,a.revision,a.sha256,a.license)
            val review=GgufHostReview(LlamaDevelopmentApproval.runtimeId,LlamaDevelopmentApproval.inventorySha256,LlamaDevelopmentApproval.componentLicenses,LlamaDevelopmentApproval.reviewReference,true)
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED){GgufModels.configureApprovedLlamaDevelopmentCpu(d,device,consent,review.copy(inventorySha256="f".repeat(64)),loader)}
            catalogFails(expectedOwnerScopeDenial){GgufModels.configureApprovedLlamaDevelopmentCpu(d,device,consent,review,loader)}
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED){GgufModels.configureCpu(d,device,consent,review,loader)}
            check(loads==0)
        }finally{dir.deleteRecursively()}
    }
    test("bounded GGUF metadata inspector validates architecture and chat delimiters") {
        val dir=Files.createTempDirectory("gguf-metadata-check").toFile()
        try {
            fun fixture(duplicate:Boolean=false):ByteArray=ByteArrayOutputStream().apply {
                fun num32(v:Int){write(java.nio.ByteBuffer.allocate(4).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(v).array())}
                fun num64(v:Long){write(java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(v).array())}
                fun string(v:String){val b=v.toByteArray();num64(b.size.toLong());write(b)}
                write("GGUF".toByteArray());num32(3);num64(1);num64(3)
                string("general.architecture");num32(8);string("llama")
                string("general.file_type");num32(4);num32(7)
                string(if(duplicate)"general.architecture" else "tokenizer.chat_template");num32(8);string("<|im_start|>user<|im_end|>")
            }.toByteArray()
            fun download(b:ByteArray):DownloadedModel {val file=File(dir,"fixture.gguf").apply{writeBytes(b)};return DownloadedModel(artifact.copy(filename="fixture.gguf",sizeBytes=b.size.toLong(),sha256=MessageDigest.getInstance("SHA-256").digest(b).joinToString(""){"%02x".format(it)}),file)}
            val info=GgufModels.inspectCompatibility(download(fixture()));check(info.architecture=="llama"&&info.fileType==7&&info.chatMlDelimiters)
            catalogFails(CatalogReason.INTEGRITY_FAILED){GgufModels.inspectCompatibility(download(fixture(true)))}
        }finally{dir.deleteRecursively()}
    }
    // Explicit host-only model files: optional exact-artifact verification, never a model download or inference.
    System.getenv("FEDERIS_GGUF_BREADTH_FIXTURES")?.let{directory->
        val root=File(directory).canonicalFile;check(root.isDirectory)
        for((name,a) in listOf("qwen05b-q4.gguf" to QwenGguf.instruct05bQ4km,"qwen05b-q8.gguf" to QwenGguf.instruct05bQ8,"smollm2-360m-q8.gguf" to SmolLmGguf.instruct360mQ8,"qwen15b-q4.gguf" to QwenGguf.instruct15bQ4km)){
            val file=File(root,name);if(file.isFile && file.length()==a.sizeBytes)test("publisher GGUF bytes and metadata: $name"){
                val info=GgufModels.inspectCompatibility(DownloadedModel(a,file));check(info.architecture==if(a==SmolLmGguf.instruct360mQ8)"llama" else "qwen2");check(info.fileType==if(a in listOf(QwenGguf.instruct05bQ8,SmolLmGguf.instruct360mQ8))7 else 15);check(info.chatMlDelimiters)
                println("GGUF evidence: ${a.sha256} ${info.architecture} type=${info.fileType} tensors=${info.header.tensorCount} metadata=${info.header.metadataCount}")
            }
        }
    }
    count += optionalRuntimeReviewChecks()
    test("GGUF benchmark metadata only, bounded workload, approved rates and denial accounting") {
        val a=QwenGguf.instruct05bQ4km;var calls=0;var clock=0L
        val report=GgufBenchmark.run(a,clockNanos={clock.also{clock+=100_000_000}}){
            calls++;if(calls==2)GgufBenchmarkOutcome(Completion.Denied(java.util.UUID.randomUUID(),Reason.GUARD_BLOCKED),null)else GgufBenchmarkOutcome(Completion.Approved(java.util.UUID.randomUUID(),"raw-private-fixture",1,a.identity,a.identity),10)
        }
        check(calls==3&&report.approvedCount==2&&report.samples.size==3&&report.medianMs==100L&&report.p95Ms==100L&&report.wallTokensPerSecond==100.0&&report.samples[1].denial==Reason.GUARD_BLOCKED&&!report.toString().contains("raw-private-fixture"))
        check(runCatching{GgufBenchmark.run(a,4){error("must not run")}}.isFailure)
    }
    test("expanded GGUF compatibility matrix: new arch/quant, pinning, sustained inference, denied outputs, cancellation and per-device reporting") {
        val entries = GgufCompatibilityCatalog.pinnedEntries
        check(entries.any { it.architecture == "phi3" && it.artifact == Phi3Gguf.mini4kQ4 && it.artifact.license == "mit" })
        check(entries.any { it.architecture == "qwen2" && it.quantization == "Q5_K_M" && it.artifact == QwenGguf.instruct05bQ5km && it.artifact.license == "apache-2.0" })
        check(entries.all {
            it.artifact.revision.matches(Regex("[0-9a-f]{40}")) &&
                it.runtimeRevision == LlamaDevelopmentApproval.runtimeRevision &&
                it.runtimeLicenses == LlamaDevelopmentApproval.componentLicenses
        })

        // Artifact verification for new phi3 and Q5_K_M synthetic GGUF fixtures + tamper rejection
        val dir = java.nio.file.Files.createTempDirectory("federis-gguf-matrix").toFile()
        try {
            fun makeGguf(arch: String, fileType: Int): ByteArray = java.io.ByteArrayOutputStream().apply {
                fun num32(v: Int) = write(java.nio.ByteBuffer.allocate(4).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(v).array())
                fun num64(v: Long) = write(java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(v).array())
                fun str(v: String) { val b = v.toByteArray(); num64(b.size.toLong()); write(b) }
                write("GGUF".toByteArray()); num32(3); num64(1); num64(3)
                str("general.architecture"); num32(8); str(arch)
                str("general.file_type"); num32(4); num32(fileType)
                str("tokenizer.chat_template"); num32(8); str("<|im_start|>user<|im_end|>")
            }.toByteArray()
            for ((arch, ftype) in listOf("phi3" to 15, "qwen2" to 17)) {
                val bytes = makeGguf(arch, ftype)
                val file = File(dir, "$arch-$ftype.gguf").apply { writeBytes(bytes) }
                val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                val art = ModelArtifact("federis-ai/$arch", "a".repeat(40), file.name, bytes.size.toLong(), sha, "mit", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
                val compat = GgufModels.inspectCompatibility(DownloadedModel(art, file))
                check(compat.architecture == arch && compat.fileType == ftype && compat.chatMlDelimiters)
                catalogFails(CatalogReason.INTEGRITY_FAILED) { GgufModels.inspectCompatibility(DownloadedModel(art.copy(sha256 = "0".repeat(64)), file)) }
            }
        } finally { dir.deleteRecursively() }

        // Sustained inference (repeats = 3 -> 9 calls), denied output, and per-(device, model, runtime) failure reporting
        var clock = 0L
        var q5Calls = 0
        val matrix = GgufBenchmark.runMatrix(
            deviceId = "LM-G850-android-31",
            entries = entries,
            repeats = 3,
            clockNanos = { clock.also { clock += 50_000_000 } }
        ) { entry, _ ->
            if (entry.artifact == Phi3Gguf.mini4kQ4) throw CatalogException(CatalogReason.INSUFFICIENT_MEMORY)
            if (entry.artifact == QwenGguf.instruct05bQ5km) {
                q5Calls++
                if (q5Calls == 5) GgufBenchmarkOutcome(Completion.Denied(java.util.UUID.randomUUID(), Reason.GUARD_BLOCKED), null)
                else GgufBenchmarkOutcome(Completion.Approved(java.util.UUID.randomUUID(), "ok", 1, entry.artifact.identity, entry.artifact.identity), 8)
            } else {
                GgufBenchmarkOutcome(Completion.Approved(java.util.UUID.randomUUID(), "ok", 1, entry.artifact.identity, entry.artifact.identity), 8)
            }
        }
        check(matrix.size == entries.size)
        val q5Result = matrix.single { it.quantization == "Q5_K_M" }
        check(q5Result.deviceId == "LM-G850-android-31" && q5Result.runtimeId == LlamaDevelopmentApproval.runtimeId)
        check(q5Result.report?.approvedCount == 8 && q5Result.report?.samples?.count { it.denial == Reason.GUARD_BLOCKED } == 1)
        val phi3Result = matrix.single { it.architecture == "phi3" }
        check(phi3Result.report == null && phi3Result.failureReason == CatalogReason.INSUFFICIENT_MEMORY.name)

        // Cooperative cancellation mid-run must propagate CancellationException
        val cancelResult = runCatching {
            var calls = 0
            GgufBenchmark.runMatrix("LM-G850-android-31", entries.take(1), repeats = 2) { entry, _ ->
                calls++
                if (calls == 2) throw kotlinx.coroutines.CancellationException("user cancelled")
                GgufBenchmarkOutcome(Completion.Approved(java.util.UUID.randomUUID(), "ok", 1, entry.artifact.identity, entry.artifact.identity), 4)
            }
        }
        check(cancelResult.exceptionOrNull() is kotlinx.coroutines.CancellationException)
    }
    test("GGUF matrix records safe failure codes, continues after exceptions, and propagates fatal errors") {
        val entries = GgufCompatibilityCatalog.pinnedEntries.take(3)
        val privateDetail = "/private/test-model.gguf: synthetic private prompt"
        val results = GgufBenchmark.runMatrix("test-device", entries) { entry, _ ->
            when (entry) {
                entries[0] -> throw EdgeException(Reason.GUARD_BLOCKED)
                entries[1] -> error(privateDetail)
                else -> GgufBenchmarkOutcome(Completion.Denied(java.util.UUID.randomUUID(), Reason.GUARD_BLOCKED), null)
            }
        }
        check(results.map { it.failureReason } == listOf(Reason.GUARD_BLOCKED.name, "UNEXPECTED_FAILURE", null))
        check(results.take(2).all { it.report == null } && results.last().report?.samples?.size == 3)
        check(privateDetail !in results.toString())

        val fatal = LinkageError("synthetic runtime linkage error")
        val failure = runCatching {
            GgufBenchmark.runMatrix("test-device", entries) { _, _ -> throw fatal }
        }
        check(failure.exceptionOrNull() === fatal)
    }
    test("network opt-in checked before credentials or transport") {
        val transport = Transport { _, _ -> error("Unexpected network") }
        var credentials = 0
        val catalog = HuggingFaceCatalog(transport, HubCredentials { credentials++; "test" })
        catalogFails(CatalogReason.NETWORK_NOT_AUTHORIZED) { catalog.listModels(CatalogQuery(), false) }
        catalogFails(CatalogReason.NETWORK_NOT_AUTHORIZED) { catalog.resolveModel("publisher/model", false) }
        check(transport.calls == 0 && credentials == 0)
    }
    test("pinned metadata, pagination and model modalities") {
        val transport = Transport { url, _ ->
            Response(body = ByteArrayInputStream((if (url.contains("/api/models?")) "[$detail]" else detail).toByteArray()),
                headers = mapOf("Link" to "<https://huggingface.co/api/models?cursor=next>; rel=\"next\""))
        }
        val catalog = HuggingFaceCatalog(transport)
        val page = catalog.listModels(CatalogQuery(), true)
        check(page.models.single().capabilities == setOf(ModelCapability.TEXT_GENERATION) && page.nextPage != null)
        val model = catalog.resolveModel("publisher/model", true)
        check(model.artifacts.single() == artifact)
        catalogFails(CatalogReason.METADATA_INVALID) { catalog.listModels(CatalogQuery(), true, "https://evil.example/api/models") }
        check(transport.calls == 2)
    }
    test("base metadata enriches missing task without erasing publisher coding claims") {
        val exported = detail.replace("\"pipeline_tag\":\"text-generation\",", "\"tags\":[\"coding\"],").replace("\"license\":\"mit\"", "\"license\":\"mit\",\"base_model\":[\"publisher/base\"]")
        val base = """{"id":"publisher/base","pipeline_tag":"text-generation","tags":["text-generation"]}"""
        val transport = Transport { url, _ -> Response(body = ByteArrayInputStream((if (url.contains("publisher/base")) base else exported).toByteArray())) }
        val model = HuggingFaceCatalog(transport).resolveModel("publisher/model", true)
        check(ModelCapability.CODING in model.model.capabilities && ModelCapability.TEXT_GENERATION in model.model.capabilities)
        check(model.model.modalities == setOf(Modality.TEXT))
    }
    test("Gemma 4 LiteRT export inherits multimodal base text support without inventing device verification") {
        val exportId = "litert-community/gemma-4-E2B-it-litert-lm"
        val export = """{"id":"$exportId","sha":"${artifact.revision}","tags":["litert-lm","base_model:google/gemma-4-E2B-it"],"cardData":{"license":"apache-2.0","base_model":["google/gemma-4-E2B-it"]},"siblings":[{"rfilename":"gemma-4-E2B-it.litertlm","lfs":{"sha256":"$hash","size":2588147712}},{"rfilename":"gemma-4-E2B-it-gpu.litertlm","lfs":{"sha256":"${"b".repeat(64)}","size":2008432640}}]}"""
        val base = """{"id":"google/gemma-4-E2B-it","pipeline_tag":"any-to-any","tags":["image-text-to-text","any-to-any"]}"""
        val transport = Transport { url, _ ->
            val body = when {
                url.contains("/api/models?") -> "[$export]"
                url.contains("/google/gemma-4-E2B-it") -> base
                else -> export
            }
            Response(body = ByteArrayInputStream(body.toByteArray()))
        }
        val catalog = HuggingFaceCatalog(transport)
        val page = catalog.listDeviceModels(device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU, true)
        val entry = page.models.single()
        check(entry.model.id == exportId && ModelCapability.TEXT_GENERATION in entry.model.capabilities)
        check(entry.assessments.first().status == FitStatus.CANDIDATE)
        check(entry.assessments.first().usableModalities == setOf(Modality.TEXT))
        check(entry.assessments.last().status == FitStatus.UNSUPPORTED) // GPU export stays blocked on CPU.
        val pressured = catalog.listDeviceModels(device.copy(availableRamBytes = 2L shl 30),
            RuntimeSupport.LITERT_TEXT, Accelerator.CPU, true, candidatesOnly = false)
        check(pressured.models.single().assessments.first().status == FitStatus.NEEDS_MEMORY)
    }
    test("device catalog resolves pinned artifacts and filters memory candidates") {
        val transport = Transport { url, _ -> Response(body = ByteArrayInputStream((if (url.contains("/api/models?")) "[$detail]" else detail).toByteArray())) }
        val catalog = HuggingFaceCatalog(transport)
        val page = catalog.listDeviceModels(device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU, true)
        check(page.models.single().assessments.single().artifact == artifact)
        check(catalog.listDeviceModels(device.copy(availableRamBytes = 1), RuntimeSupport.LITERT_TEXT, Accelerator.CPU, true).models.isEmpty())
        val before = transport.calls
        catalogFails(CatalogReason.UNSUPPORTED_RUNTIME) { catalog.listDeviceModels(device, RuntimeSupport.LITERT_TEXT, Accelerator.NPU, true) }
        check(transport.calls == before)
    }
    test("malformed and oversized metadata cannot supply an artifact") {
        val transport = Transport { _, _ -> Response(body = ByteArrayInputStream("{broken".toByteArray())) }
        catalogFails(CatalogReason.METADATA_INVALID) { HuggingFaceCatalog(transport).listModels(CatalogQuery(), true) }
        transport.handler = { _, _ -> Response(body = ByteArrayInputStream(ByteArray(4_194_305) { 32 })) }
        catalogFails(CatalogReason.METADATA_INVALID) { HuggingFaceCatalog(transport).listModels(CatalogQuery(), true) }
    }
    test("CPU GPU NPU ABI RAM and specialized artifact admission") {
        check(DeviceModelMatcher.assess(artifact, device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU).status == FitStatus.CANDIDATE)
        check(DeviceModelMatcher.assess(artifact, device, RuntimeSupport.LITERT_TEXT, Accelerator.GPU).status == FitStatus.CANDIDATE)
        check(DeviceModelMatcher.assess(artifact, device, RuntimeSupport.LITERT_TEXT, Accelerator.NPU).status == FitStatus.UNSUPPORTED)
        val npu = RuntimeSupport.LITERT_TEXT.copy(id = "host-npu", accelerators = setOf(Accelerator.NPU), verifiedArtifacts = mapOf(hash to setOf(Accelerator.NPU)))
        check(DeviceModelMatcher.assess(artifact, device.copy(npuVerified = true, verifiedNpuBackends = setOf("host-npu")), npu, Accelerator.NPU).status == FitStatus.CANDIDATE)
        check(DeviceModelMatcher.assess(artifact, device.copy(availableRamBytes = 1), RuntimeSupport.LITERT_TEXT, Accelerator.CPU).status == FitStatus.NEEDS_MEMORY)
        check(DeviceModelMatcher.assess(artifact, device.copy(abis = listOf("armeabi-v7a")), RuntimeSupport.LITERT_TEXT, Accelerator.CPU).status == FitStatus.UNSUPPORTED)
        check(DeviceModelMatcher.assess(artifact.copy(filename = "model_Qualcomm_SM8750.litertlm"), device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU).status == FitStatus.UNSUPPORTED)
        check(DeviceModelMatcher.assess(artifact.copy(filename = "model.gguf"), device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU).status == FitStatus.UNSUPPORTED)
        check(DeviceModelMatcher.assess(artifact.copy(capabilities = setOf(ModelCapability.UNKNOWN)), device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU).status == FitStatus.UNKNOWN)
    }
    test("capability modality filters and deterministic file-size sort") {
        val first = HubModel("publisher/text", null, "mit", false, "text-generation", emptySet(), setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION), listOf("x.litertlm"), 100, 2, emptyList())
        val second = first.copy(id = "publisher/vision", modalities = setOf(Modality.IMAGE), capabilities = setOf(ModelCapability.VISION), likes = 200)
        check(DeviceModelMatcher.filterAndSort(listOf(first, second), Modality.IMAGE, ModelCapability.VISION, CatalogSort.LIKES) == listOf(second))
        val a = DeviceModelMatcher.assess(artifact, device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU)
        check(DeviceModelMatcher.sortAssessments(listOf(a.copy(artifact = artifact.copy(sizeBytes = 8000)), a), CatalogSort.SMALLEST).first() == a)
    }
    test("untrusted URL credentials and model path rejected before network") {
        for (url in listOf("http://huggingface.co/api/models", "https://huggingface.co.evil.example/api/models", "https://secret@huggingface.co/api/models")) {
            catalogFails(CatalogReason.NETWORK_NOT_AUTHORIZED) { HttpsHubTransport().open(url, emptyMap()) }
        }
        catalogFails(CatalogReason.METADATA_INVALID) { artifact.copy(filename = "../model.litertlm") }
        catalogFails(CatalogReason.METADATA_INVALID) { artifact.copy(revision = "main") }
    }
    val directory = Files.createTempDirectory("federis-catalog-checks").toFile()
    try {
        test("consent binds exact file revision and license before transport") {
            val transport = Transport { _, _ -> error("Unexpected network") }; val provisioner = ModelProvisioner(directory, transport)
            catalogFails(CatalogReason.NETWORK_NOT_AUTHORIZED) { provisioner.downloadModel(artifact, consent.copy(networkAuthorized = false)) }
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED) { provisioner.downloadModel(artifact, consent.copy(revision = "b".repeat(40))) }
            catalogFails(CatalogReason.LICENSE_NOT_REVIEWED) { provisioner.downloadModel(artifact, consent.copy(licenseReviewed = false)) }
            check(transport.calls == 0)
        }
        test("successful bounded download and cache verification") {
            val transport = Transport { url, _ ->
                check(url.contains(artifact.revision) && url.endsWith(artifact.filename))
                Response(body = ByteArrayInputStream(bytes), headers = mapOf("Content-Length" to bytes.size.toString()))
            }
            val provisioner = ModelProvisioner(directory, transport)
            val downloaded = provisioner.downloadModel(artifact, consent)
            check(downloaded.file.readBytes().contentEquals(bytes))
            check(provisioner.downloadModel(artifact, consent).file == downloaded.file && transport.calls == 1)
            downloaded.file.writeBytes(ByteArray(bytes.size))
            catalogFails(CatalogReason.INTEGRITY_FAILED) { provisioner.downloadModel(artifact, consent) }
            downloaded.file.delete()
        }
        test("wrong hash and byte overflow never publish final file") {
            val transport = Transport { _, _ -> Response(body = ByteArrayInputStream(ByteArray(bytes.size))) }
            val provisioner = ModelProvisioner(directory, transport)
            catalogFails(CatalogReason.INTEGRITY_FAILED) { provisioner.downloadModel(artifact, consent) }
            check(!File(directory, "$hash.litertlm").exists())
            transport.handler = { _, _ -> Response(body = ByteArrayInputStream(bytes + byteArrayOf(0))) }
            catalogFails(CatalogReason.INTEGRITY_FAILED) { provisioner.downloadModel(artifact, consent) }
            check(!File(directory, "$hash.litertlm").exists())
        }
        test("resumed Range requires matching offset and total then verifies full digest") {
            File(directory, "$hash.${artifact.revision}.partial").writeBytes(bytes.copyOfRange(0, 1000))
            val transport = Transport { _, headers ->
                check(headers["Range"] == "bytes=1000-")
                Response(206, ByteArrayInputStream(bytes.copyOfRange(1000, bytes.size)), mapOf("Content-Range" to "bytes 1000-4095/4096"))
            }
            val downloaded = ModelProvisioner(directory, transport).downloadModel(artifact, consent)
            check(downloaded.file.readBytes().contentEquals(bytes)); downloaded.file.delete()
        }
        test("server ignoring resume range cannot corrupt or activate a model") {
            File(directory, "$hash.${artifact.revision}.partial").writeBytes(bytes.copyOfRange(0, 1000))
            val transport = Transport { _, _ -> Response(body = ByteArrayInputStream(bytes)) }
            catalogFails(CatalogReason.INTEGRITY_FAILED) { ModelProvisioner(directory, transport).downloadModel(artifact, consent) }
            check(!File(directory, "$hash.litertlm").exists())
        }
        test("cancelled download remains partial and is never configured") {
            val transport = Transport { _, _ -> Response(body = ByteArrayInputStream(bytes)) }
            val provisioner = ModelProvisioner(directory, transport)
            try {
                provisioner.downloadModel(artifact, consent) { if (it.completedBytes > 0) throw CancellationException("Test cancellation") }
                error("Expected cancellation")
            } catch (_: CancellationException) { }
            check(!File(directory, "$hash.litertlm").exists())
            check(File(directory, "$hash.${artifact.revision}.partial").exists())
            val resumed = provisioner.downloadModel(artifact, consent)
            check(resumed.file.readBytes().contentEquals(bytes)); resumed.file.delete()
        }
        test("configure verifies integrity and calls only an explicit host loader") {
            val transport = Transport { _, _ -> Response(body = ByteArrayInputStream(bytes)) }
            val provisioner = ModelProvisioner(directory, transport)
            val downloaded = provisioner.downloadModel(artifact, consent)
            var loads = 0
            val loader = LocalModelLoader { config ->
                loads++; check(config.file == downloaded.file && config.artifact == artifact)
                object : ManagedLocalRuntime {
                    var closed = false
                    override suspend fun generate(input: String, limits: Limits, output: OutputSink): Int {
                        check(!closed); output.append("verified test provider"); return 1
                    }
                    override suspend fun close() { closed = true }
                }
            }
            catalogFails(CatalogReason.UNSUPPORTED_RUNTIME) { provisioner.configureModel(downloaded, device, RuntimeSupport.LITERT_TEXT, Accelerator.NPU, loader) }
            check(loads == 0)
            val configured = provisioner.configureModel(downloaded, device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU, loader)
            check(configured.provider.descriptor.modelId == artifact.identity && loads == 1); configured.runtime.close()
            downloaded.file.writeBytes(ByteArray(bytes.size))
            catalogFails(CatalogReason.INTEGRITY_FAILED) { provisioner.configureModel(downloaded, device, RuntimeSupport.LITERT_TEXT, Accelerator.CPU, loader) }
            check(loads == 1)
        }
    } finally { directory.deleteRecursively() }
    return count
}
