package com.federis.edge.catalog

import com.federis.edge.DeviceHardware
import java.security.MessageDigest
import java.util.Base64

enum class CatalogReason { NETWORK_NOT_AUTHORIZED, METADATA_INVALID, HTTP_UNAUTHORIZED, RATE_LIMITED, UNAVAILABLE, LICENSE_NOT_REVIEWED, UNSUPPORTED_RUNTIME, INSUFFICIENT_MEMORY, INSUFFICIENT_STORAGE, INTEGRITY_FAILED, DOWNLOAD_BUSY }
class CatalogException(val reason: CatalogReason) : Exception(reason.name)
internal fun fail(reason: CatalogReason): Nothing = throw CatalogException(reason)
enum class Modality { TEXT, IMAGE, AUDIO, VIDEO, MULTIMODAL, UNKNOWN }
enum class ModelCapability { TEXT_GENERATION, EMBEDDINGS, CLASSIFICATION, TRANSLATION, SPEECH_RECOGNITION, SPEECH_SYNTHESIS, IMAGE_GENERATION, VIDEO_GENERATION, VISION, QUESTION_ANSWERING, SUMMARIZATION, CODING, REASONING, TOOL_USE, UNKNOWN }
enum class Accelerator { CPU, GPU, NPU }
enum class CatalogSort { DOWNLOADS, LIKES, NAME, NEWEST, SMALLEST }
data class CatalogQuery(val search: String = "", val runtimeOnly: Boolean = true, val task: String? = null,
    val sort: CatalogSort = CatalogSort.DOWNLOADS, val limit: Int = 20)
data class HubModel(val id: String, val revision: String?, val license: String?, val gated: Boolean,
    val task: String?, val tags: Set<String>, val modalities: Set<Modality>, val capabilities: Set<ModelCapability>,
    val files: List<String>, val downloads: Long, val likes: Long, val baseModels: List<String>, val modifiedMillis: Long = 0)
data class CatalogPage(val models: List<HubModel>, val nextPage: String?)
data class ModelArtifact(val repository: String, val revision: String, val filename: String, val sizeBytes: Long,
    val sha256: String, val license: String?, val gated: Boolean, val modalities: Set<Modality>, val capabilities: Set<ModelCapability>) {
    init { validateRepo(repository); validatePath(filename); if (!weightFile(filename)) fail(CatalogReason.METADATA_INVALID); if (!revision.matches(Regex("[a-f0-9]{40}")) || !sha256.matches(Regex("[a-f0-9]{64}")) || sizeBytes <= 0) fail(CatalogReason.METADATA_INVALID) }
    val identity: String get() = "hf." + Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest("$repository@$revision/$filename#$sha256".toByteArray(Charsets.UTF_8)))
}
data class ResolvedModel(val model: HubModel, val artifacts: List<ModelArtifact>)
data class DeviceModelEntry(val model: HubModel, val assessments: List<ModelAssessment>)
data class DeviceModelPage(val models: List<DeviceModelEntry>, val nextPage: String?)
data class RuntimeSupport(val id: String, val extensions: Set<String>, val accelerators: Set<Accelerator>,
    val inputModalities: Set<Modality>, val capabilities: Set<ModelCapability>, val abis: Set<String> = setOf("arm64-v8a", "x86_64"),
    val requiredCpuFeatures: Set<String> = emptySet(), val verifiedArtifacts: Map<String, Set<Accelerator>> = emptyMap()) {
    companion object { val LITERT_TEXT = RuntimeSupport("litert-lm-0.18.0", setOf("litertlm"), setOf(Accelerator.CPU, Accelerator.GPU), setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION)) }
}
enum class FitStatus { CANDIDATE, NEEDS_MEMORY, UNSUPPORTED, UNKNOWN }
data class ModelAssessment(val artifact: ModelArtifact, val backend: Accelerator, val status: FitStatus,
    val estimatedRamBytes: Long?, val reasons: List<String>, val usableModalities: Set<Modality>)
object DeviceModelMatcher {
    fun assess(artifact: ModelArtifact, device: DeviceHardware, runtime: RuntimeSupport, backend: Accelerator): ModelAssessment {
        val reasons = mutableListOf<String>()
        val extension = artifact.filename.substringAfterLast('.').lowercase()
        val name = artifact.filename.substringAfterLast('/').lowercase()
        val specialized = name.contains(Regex("(?:qualcomm|mediatek|tensor|intel|sm[0-9]{4}|mt[0-9]{4}|qcs[0-9]{4}|[-_]npu|\\bweb\\b|[-_]web[.-])"))
        val capability = artifact.capabilities.intersect(runtime.capabilities)
        val verified = backend in runtime.verifiedArtifacts[artifact.sha256].orEmpty()
        if (extension !in runtime.extensions) reasons += "No registered runtime for this file format"
        if (backend !in runtime.accelerators) reasons += "Runtime does not implement the selected accelerator"
        if (device.abis.none { it in runtime.abis }) reasons += "Device ABI is not supported by this runtime"
        if (device.cpuCores <= 0) reasons += "CPU configuration is unknown"
        if (name.contains("arm64") && "arm64-v8a" !in device.abis && !verified) reasons += "Publisher labels this artifact arm64-specific"
        if (name.contains("x86_64") && "x86_64" !in device.abis && !verified) reasons += "Publisher labels this artifact x86_64-specific"
        if (specialized && !verified) reasons += "Chip-specific or web artifact requires separately verified deployment support"
        if (backend == Accelerator.CPU && name.contains("-gpu") && !verified) reasons += "Publisher labels this artifact GPU-specific"
        if (backend == Accelerator.CPU && !device.cpuFeatures.containsAll(runtime.requiredCpuFeatures)) reasons += "Required CPU instruction-set features are unknown or unavailable"
        if (backend == Accelerator.GPU && device.glesVersion < 0x30000) reasons += "Device does not report GLES 3 hardware support"
        if (backend == Accelerator.NPU && (!device.npuVerified || runtime.id !in device.verifiedNpuBackends || !verified)) reasons += "NPU/backend support has not been verified"
        val usable = artifact.modalities.intersect(runtime.inputModalities)
        if (reasons.isNotEmpty()) return ModelAssessment(artifact, backend, FitStatus.UNSUPPORTED, null, reasons, usable)
        if (capability.isEmpty() || usable.isEmpty()) {
            val unknown = ModelCapability.UNKNOWN in artifact.capabilities || Modality.UNKNOWN in artifact.modalities || artifact.modalities == setOf(Modality.MULTIMODAL)
            return ModelAssessment(artifact, backend, if (unknown) FitStatus.UNKNOWN else FitStatus.UNSUPPORTED, null,
                listOf(if (unknown) "Publisher metadata does not establish a capability/modality supported by this runtime" else "Runtime does not implement the declared capability/input modality"), usable)
        }
        // Conservative weight-size heuristic, not measured peak RSS or a guarantee of native/GPU allocation.
        val reserve = maxOf(512L * 1024 * 1024, artifact.sizeBytes / 4)
        val estimated = if (artifact.sizeBytes > Long.MAX_VALUE - reserve) Long.MAX_VALUE else artifact.sizeBytes + reserve
        val osReserve = maxOf(512L * 1024 * 1024, device.totalRamBytes / 10)
        val fits = estimated <= device.availableRamBytes && estimated <= device.totalRamBytes - osReserve
        return ModelAssessment(artifact, backend, if (fits) FitStatus.CANDIDATE else FitStatus.NEEDS_MEMORY, estimated,
            listOf(if (fits) "Estimated memory fit; actual engine initialization still required" else "Insufficient estimated headroom; unload other models/apps and reassess",
                "Publisher modality metadata does not prove compiled artifact modality support; configured runtime uses ${usable.joinToString()}",
                if (backend == Accelerator.GPU) "GLES observation does not prove LiteRT GPU/driver compatibility" else "CPU execution and token memory require device testing"), usable)
    }
    fun filterAndSort(models: List<HubModel>, modality: Modality?, capability: ModelCapability?, sort: CatalogSort): List<HubModel> {
        val filtered = models.filter { (modality == null || modality in it.modalities) && (capability == null || capability in it.capabilities) }
        return when (sort) {
            CatalogSort.LIKES -> filtered.sortedByDescending { it.likes }
            CatalogSort.NAME -> filtered.sortedBy { it.id.lowercase() }
            CatalogSort.NEWEST -> filtered.sortedByDescending { it.modifiedMillis }
            else -> filtered.sortedByDescending { it.downloads }
        }
    }
    fun sortAssessments(values: List<ModelAssessment>, sort: CatalogSort): List<ModelAssessment> =
        if (sort == CatalogSort.SMALLEST) values.sortedBy { it.artifact.sizeBytes } else values
}
internal fun validateRepo(repo: String) {
    if (!repo.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")) || ".." in repo) fail(CatalogReason.METADATA_INVALID)
}
internal fun validatePath(path: String) {
    if (path.length !in 1..256 || path.startsWith('/') || path.contains('\\') || path.any { it.code < 32 } ||
        path.split('/').any { it.isEmpty() || it == "." || it == ".." }) fail(CatalogReason.METADATA_INVALID)
}
