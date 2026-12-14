package com.federis.edge.catalog

import com.federis.edge.DeviceHardware
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.io.RandomAccessFile

/** Reviewed publisher/base metadata; no bundled weights or inference runtime. */
object QwenGguf {
    val instruct05bQ4km = ModelArtifact("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "9217f5db79a29953eb74d5343926648285ec7e67",
        "qwen2.5-0.5b-instruct-q4_k_m.gguf", 491400032, "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db",
        "apache-2.0", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
    val instruct05bQ8 = ModelArtifact("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "9217f5db79a29953eb74d5343926648285ec7e67",
        "qwen2.5-0.5b-instruct-q8_0.gguf", 675710816, "ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e",
        "apache-2.0",false,setOf(Modality.TEXT),setOf(ModelCapability.TEXT_GENERATION))
    val instruct15bQ4km = ModelArtifact("Qwen/Qwen2.5-1.5B-Instruct-GGUF", "91cad51170dc346986eccefdc2dd33a9da36ead9",
        "qwen2.5-1.5b-instruct-q4_k_m.gguf",1117320736,"6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e",
        "apache-2.0",false,setOf(Modality.TEXT),setOf(ModelCapability.TEXT_GENERATION))
    val instruct05bQ5km = ModelArtifact("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "9217f5db79a29953eb74d5343926648285ec7e67",
        "qwen2.5-0.5b-instruct-q5_k_m.gguf", 522186592, "041474553fcabfc2a2d67903f9d2c2e50bd92528e670da4f33b5d0ce6e59fd55",
        "apache-2.0", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
}
object SmolLmGguf {
    val instruct360mQ8 = ModelArtifact("HuggingFaceTB/SmolLM2-360M-Instruct-GGUF","593b5a2e04c8f3e4ee880263f93e0bd2901ad47f",
        "smollm2-360m-instruct-q8_0.gguf",386404992,"48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201",
        "apache-2.0",false,setOf(Modality.TEXT),setOf(ModelCapability.TEXT_GENERATION))
}
object Phi3Gguf {
    val mini4kQ4 = ModelArtifact("microsoft/Phi-3-mini-4k-instruct-gguf", "a64113399c2f6b8ad3e11c394733a2ddadaa7f33",
        "Phi-3-mini-4k-instruct-q4.gguf", 2393231072, "8a83c7fb9049a9b2e92266fa7ad04933bb53aa1e85136b7b30f1b8000ff2edef",
        "mit", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
}

data class GgufHeader(val version: Int, val tensorCount: Long, val metadataCount: Long)
data class GgufCompatibility(val header:GgufHeader,val architecture:String,val fileType:Int,val chatMlDelimiters:Boolean)

/** Bounded header inspection and exact artifact identity; not a full tensor/architecture parser. */
object GgufModels {
    private val allowed = setOf("apache-2.0", "mit", "bsd-2-clause", "bsd-3-clause")
    suspend fun inspect(downloaded: DownloadedModel): GgufHeader = withContext(Dispatchers.IO) {
        val artifact = downloaded.artifact; val file = downloaded.file
        if (!artifact.filename.endsWith(".gguf", true) || Regex("-\\d{5}-of-\\d{5}\\.gguf$", RegexOption.IGNORE_CASE).containsMatchIn(artifact.filename)) fail(CatalogReason.UNSUPPORTED_RUNTIME)
        if (!file.isFile || file.length() != artifact.sizeBytes || artifact.sizeBytes < 24) fail(CatalogReason.INTEGRITY_FAILED)
        val digest = MessageDigest.getInstance("SHA-256")
        val header = ByteArray(24)
        file.inputStream().use { input ->
            var offset = 0; while (offset < header.size) { currentCoroutineContext().ensureActive(); val read = input.read(header, offset, header.size-offset); if (read <= 0) fail(CatalogReason.INTEGRITY_FAILED); offset += read }
            digest.update(header); val buffer = ByteArray(65536)
            while (true) { currentCoroutineContext().ensureActive(); val n = input.read(buffer); if (n < 0) break; digest.update(buffer,0,n) }
        }
        if (digest.digest().joinToString("") { "%02x".format(it) } != artifact.sha256 || file.length() != artifact.sizeBytes) fail(CatalogReason.INTEGRITY_FAILED)
        if (!header.copyOfRange(0,4).contentEquals(byteArrayOf(71,71,85,70))) fail(CatalogReason.INTEGRITY_FAILED)
        val data = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN); data.position(4)
        val version = data.int; val tensors = data.long; val metadata = data.long
        if (version !in 2..3 || tensors !in 1..1_000_000 || metadata !in 1..1_000_000 || tensors > (artifact.sizeBytes-24)/16 || metadata > (artifact.sizeBytes-24)/12) fail(CatalogReason.INTEGRITY_FAILED)
        GgufHeader(version,tensors,metadata)
    }

    /** Bounded metadata inspection after exact byte verification. Does not parse tensors or execute a model. */
    suspend fun inspectCompatibility(downloaded:DownloadedModel):GgufCompatibility=withContext(Dispatchers.IO){
        val header=inspect(downloaded); if(header.metadataCount>4096) fail(CatalogReason.UNSUPPORTED_RUNTIME)
        RandomAccessFile(downloaded.file,"r").use { input ->
            val ceiling=minOf(input.length(),64L*1024*1024)
            fun need(n:Long){if(n<0 || n>ceiling-input.filePointer)fail(CatalogReason.INTEGRITY_FAILED)}
            fun u32():Int{need(4);return Integer.reverseBytes(input.readInt())}
            fun u64():Long{need(8);return java.lang.Long.reverseBytes(input.readLong()).also{if(it<0)fail(CatalogReason.INTEGRITY_FAILED)}}
            fun skip(n:Long){need(n);input.seek(input.filePointer+n)}
            fun string(read:Boolean,max:Long):String {val len=u64();if(len>max)fail(CatalogReason.INTEGRITY_FAILED);need(len);if(!read){skip(len);return ""};return ByteArray(len.toInt()).also(input::readFully).toString(Charsets.UTF_8)}
            fun fixed(type:Int)=when(type){0,1,7->1;2,3->2;4,5,6->4;10,11,12->8;else->0}
            suspend fun skipValue(type:Int) {
                val bytes=fixed(type);if(bytes>0){skip(bytes.toLong());return}
                if(type==8){string(false,1_048_576);return}
                if(type!=9)fail(CatalogReason.INTEGRITY_FAILED)
                val element=u32();val count=u64();if(count>1_000_000)fail(CatalogReason.INTEGRITY_FAILED)
                val width=fixed(element);if(width>0){skip(count*width);return}
                if(element!=8)fail(CatalogReason.INTEGRITY_FAILED)
                repeat(count.toInt()){if(it%1024==0)currentCoroutineContext().ensureActive();string(false,1_048_576)}
            }
            input.seek(24);val keys=mutableSetOf<String>();var arch:String?=null;var type:Int?=null;var chat=false
            repeat(header.metadataCount.toInt()){
                currentCoroutineContext().ensureActive();val key=string(true,256);if(!keys.add(key))fail(CatalogReason.INTEGRITY_FAILED);val tag=u32()
                when(key){
                    "general.architecture"->{if(tag!=8)fail(CatalogReason.INTEGRITY_FAILED);arch=string(true,64).also{if(!it.matches(Regex("[a-z0-9_-]{1,64}")))fail(CatalogReason.INTEGRITY_FAILED)}}
                    "general.file_type"->{if(tag!=4)fail(CatalogReason.INTEGRITY_FAILED);type=u32()}
                    "tokenizer.chat_template"->{if(tag!=8)fail(CatalogReason.INTEGRITY_FAILED);val template=string(true,16384);chat=template.contains("<|im_start|>")&&template.contains("<|im_end|>")}
                    else->skipValue(tag)
                }
            }
            GgufCompatibility(header,arch?:fail(CatalogReason.UNSUPPORTED_RUNTIME),type?:fail(CatalogReason.UNSUPPORTED_RUNTIME),chat)
        }
    }

    /** CPU only. Runtime review is a host assertion about a separately installed build, NOT legal clearance by the SDK. */
    suspend fun configureCpu(downloaded: DownloadedModel, device: DeviceHardware, modelReview: ModelDownloadConsent,
                             runtimeReview: GgufHostReview, loader: LocalModelLoader): ConfiguredLocalModel {
        val artifact = downloaded.artifact
        if (!modelReview.licenseReviewed || artifact.license?.lowercase() !in allowed || modelReview.repository != artifact.repository ||
            modelReview.revision != artifact.revision || modelReview.sha256 != artifact.sha256 || modelReview.license != artifact.license) fail(CatalogReason.LICENSE_NOT_REVIEWED)
        if (!runtimeReview.approved || runtimeReview.componentLicenses.isEmpty() || runtimeReview.componentLicenses.any { it.lowercase() !in allowed }) fail(CatalogReason.LICENSE_NOT_REVIEWED)
        return configureReviewed(downloaded,device,runtimeReview,loader)
    }

    /** Explicit owner-approved local development exception for ONE pinned CPU-only llama.cpp build and individually reviewed artifacts.
     * Not redistribution clearance; the normal configureCpu license gate is unchanged. Host must independently verify the exact inventory bytes. */
    suspend fun configureApprovedLlamaDevelopmentCpu(downloaded: DownloadedModel, device: DeviceHardware, modelReview: ModelDownloadConsent,
                                                      runtimeReview: GgufHostReview, loader: LocalModelLoader): ConfiguredLocalModel {
        val artifact=downloaded.artifact
        if(!ownerDevelopmentRuntimeEnabled || artifact !in LlamaDevelopmentApproval.reviewedArtifacts || !modelReview.licenseReviewed || modelReview.repository!=artifact.repository || modelReview.revision!=artifact.revision || modelReview.sha256!=artifact.sha256 || modelReview.license!=artifact.license ||
            !runtimeReview.approved || runtimeReview.runtimeId!=LlamaDevelopmentApproval.runtimeId || runtimeReview.reviewReference!=LlamaDevelopmentApproval.reviewReference ||
            runtimeReview.inventorySha256!=LlamaDevelopmentApproval.inventorySha256 ||
            runtimeReview.componentLicenses.map { it.lowercase() }.toSet()!=LlamaDevelopmentApproval.componentLicenses) fail(CatalogReason.LICENSE_NOT_REVIEWED)
        return configureReviewed(downloaded,device,runtimeReview,loader,true)
    }

    private suspend fun configureReviewed(downloaded: DownloadedModel, device: DeviceHardware, runtimeReview: GgufHostReview, loader: LocalModelLoader,development:Boolean=false): ConfiguredLocalModel {
        if(development){
            val info=inspectCompatibility(downloaded);val a=downloaded.artifact
            val expectedArch=if(a==SmolLmGguf.instruct360mQ8)"llama" else "qwen2"
            val expectedType=if(a==QwenGguf.instruct05bQ8 || a==SmolLmGguf.instruct360mQ8)7 else 15
            if(info.architecture!=expectedArch || info.fileType!=expectedType || !info.chatMlDelimiters)fail(CatalogReason.UNSUPPORTED_RUNTIME)
        }else inspect(downloaded)
        // Existing provisioning gate checks device fit and repeats exact hash before passing the file to the independently reviewed host loader.
        return ModelProvisioner(downloaded.file.absoluteFile.parentFile ?: fail(CatalogReason.INTEGRITY_FAILED)).configureModel(downloaded,device,
            RuntimeSupport(runtimeReview.runtimeId,setOf("gguf"),setOf(Accelerator.CPU),setOf(Modality.TEXT),setOf(ModelCapability.TEXT_GENERATION)),Accelerator.CPU,loader)
    }
}

object LlamaDevelopmentApproval {
    const val runtimeId = "llama-cpp-2d8a325-android-arm64-cpu-dev"
    const val reviewReference = "owner-approved-2026-11-24-local-development-only"
    const val inventorySha256 = "90118b430ba0f7358bf6ec5b633213c7f63a707cf1755cb60e985a162f24ee75"
    /** New artifacts are reviewed candidates, not proof of physical inference compatibility. */
    val reviewedArtifacts:List<ModelArtifact> get() = listOf(QwenGguf.instruct05bQ4km,QwenGguf.instruct05bQ8,QwenGguf.instruct15bQ4km,SmolLmGguf.instruct360mQ8)
    val componentLicenses: Set<String> get() = setOf("mit","unicode-3.0","apache-2.0 with llvm-exception")
}

data class GgufHostReview(val runtimeId: String, val inventorySha256: String, val componentLicenses: Set<String>, val reviewReference: String, val approved: Boolean) {
    init { require(runtimeId.matches(Regex("[A-Za-z0-9_.-]{1,80}")) && inventorySha256.matches(Regex("[a-f0-9]{64}")) && reviewReference.isNotBlank() && reviewReference.length <= 256) }
}

data class GgufMatrixEntry(
    val artifact: ModelArtifact,
    val architecture: String,
    val fileType: Int,
    val quantization: String,
    val runtimeId: String,
    val runtimeRevision: String,
    val runtimeLicenses: Set<String>
) {
    init {
        require(architecture.matches(Regex("[a-z0-9_-]{1,64}")) && fileType >= 0 && quantization.isNotBlank())
        require(runtimeId.matches(Regex("[A-Za-z0-9_.-]{1,80}")) && runtimeRevision.isNotBlank() && runtimeLicenses.isNotEmpty())
        require(!artifact.license.isNullOrBlank())
    }
}

object GgufCompatibilityCatalog {
    val pinnedEntries: List<GgufMatrixEntry> = listOf(
        GgufMatrixEntry(QwenGguf.instruct05bQ4km, "qwen2", 15, "Q4_K_M", LlamaDevelopmentApproval.runtimeId, "2d8a325", LlamaDevelopmentApproval.componentLicenses),
        GgufMatrixEntry(QwenGguf.instruct05bQ8, "qwen2", 7, "Q8_0", LlamaDevelopmentApproval.runtimeId, "2d8a325", LlamaDevelopmentApproval.componentLicenses),
        GgufMatrixEntry(QwenGguf.instruct05bQ5km, "qwen2", 17, "Q5_K_M", LlamaDevelopmentApproval.runtimeId, "2d8a325", LlamaDevelopmentApproval.componentLicenses),
        GgufMatrixEntry(QwenGguf.instruct15bQ4km, "qwen2", 15, "Q4_K_M", LlamaDevelopmentApproval.runtimeId, "2d8a325", LlamaDevelopmentApproval.componentLicenses),
        GgufMatrixEntry(SmolLmGguf.instruct360mQ8, "llama", 7, "Q8_0", LlamaDevelopmentApproval.runtimeId, "2d8a325", LlamaDevelopmentApproval.componentLicenses),
        GgufMatrixEntry(Phi3Gguf.mini4kQ4, "phi3", 15, "Q4_K_M", LlamaDevelopmentApproval.runtimeId, "2d8a325", LlamaDevelopmentApproval.componentLicenses)
    )
}
