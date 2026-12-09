package com.federis.edge.catalog

import com.google.gson.*
import kotlinx.coroutines.*
import java.io.ByteArrayOutputStream
import java.net.URI

/** Optional provisioning client. No prompt, audit, identity or device profile is uploaded. */
class HuggingFaceCatalog(private val transport: HubTransport = HttpsHubTransport(), private val credentials: HubCredentials? = null) {
    private val baseClaims = java.util.concurrent.ConcurrentHashMap<String, HubModel>()
    suspend fun listModels(query: CatalogQuery, networkAuthorized: Boolean, nextPage: String? = null): CatalogPage {
        if (!networkAuthorized) fail(CatalogReason.NETWORK_NOT_AUTHORIZED)
        if (query.search.length > 120 || query.limit !in 1..50 || query.task?.matches(Regex("[a-z-]{1,60}")) == false) fail(CatalogReason.METADATA_INVALID)
        val sort = when (query.sort) { CatalogSort.LIKES -> "likes"; CatalogSort.NEWEST -> "lastModified"; else -> "downloads" }
        val url = nextPage?.also {
            val uri = URI(it)
            if (it.length > 8192 || uri.scheme != "https" || uri.host != "huggingface.co" || uri.path != "/api/models" || uri.port != -1 || uri.userInfo != null || uri.fragment != null) fail(CatalogReason.METADATA_INVALID)
        } ?: buildString {
            append("https://huggingface.co/api/models?full=true&cardData=true&limit=${query.limit}&sort=$sort&direction=-1")
            if (query.search.isNotEmpty()) append("&search=${component(query.search)}")
            if (query.runtimeOnly) append("&filter=litert-lm")
            query.task?.let { append("&pipeline_tag=${component(it)}") }
        }
        val response = json(url)
        try {
            val array = response.first.asJsonArray
            if (array.size() > 50) fail(CatalogReason.METADATA_INVALID)
            val models = array.filter { it.asJsonObject.get("private")?.asBoolean != true && it.asJsonObject.get("disabled")?.asBoolean != true }.map { parseModel(it.asJsonObject) }.filter { it.files.any(::weightFile) }
            val sources = models.filter { ModelCapability.UNKNOWN in it.capabilities || it.task == null }.mapNotNull { it.baseModels.firstOrNull() }.distinct().take(8).toSet()
            val enriched = models.map { if (it.baseModels.firstOrNull() in sources) enrich(it) else it }
            return CatalogPage(enriched, response.second)
        } catch (e: CatalogException) { throw e } catch (_: Exception) { fail(CatalogReason.METADATA_INVALID) }
    }
    /** Bounded page of device-assessed artifacts. Candidates are estimates, never verified device support. */
    suspend fun listDeviceModels(device: com.federis.edge.DeviceHardware, runtime: RuntimeSupport,
                                 backend: Accelerator, networkAuthorized: Boolean,
                                 query: CatalogQuery = CatalogQuery(limit = 8), nextPage: String? = null,
                                 candidatesOnly: Boolean = true): DeviceModelPage {
        if (!networkAuthorized) fail(CatalogReason.NETWORK_NOT_AUTHORIZED)
        if (query.limit !in 1..8) fail(CatalogReason.METADATA_INVALID)
        if (backend !in runtime.accelerators) fail(CatalogReason.UNSUPPORTED_RUNTIME)
        val page = listModels(query, true, nextPage)
        if (page.models.size > query.limit) fail(CatalogReason.METADATA_INVALID)
        val entries = mutableListOf<DeviceModelEntry>()
        for (model in page.models) {
            val resolved = resolveModel(model.id, true, model.revision)
            val assessments = resolved.artifacts.map { DeviceModelMatcher.assess(it, device, runtime, backend) }
            if (!candidatesOnly || assessments.any { it.status == FitStatus.CANDIDATE }) entries += DeviceModelEntry(resolved.model, assessments)
        }
        val sorted = if (query.sort == CatalogSort.SMALLEST) entries.sortedBy { entry ->
            entry.assessments.filter { it.status == FitStatus.CANDIDATE }.minOfOrNull { it.artifact.sizeBytes } ?: Long.MAX_VALUE
        } else {
            val order = DeviceModelMatcher.filterAndSort(entries.map { it.model }, null, null, query.sort).mapIndexed { index, model -> model.id to index }.toMap()
            entries.sortedBy { order[it.model.id] }
        }
        return DeviceModelPage(sorted, page.nextPage)
    }
    suspend fun resolveModel(repository: String, networkAuthorized: Boolean, revision: String? = null): ResolvedModel {
        if (!networkAuthorized) fail(CatalogReason.NETWORK_NOT_AUTHORIZED)
        validateRepo(repository)
        if (revision != null && !revision.matches(Regex("[a-f0-9]{40}"))) fail(CatalogReason.METADATA_INVALID)
        val path = repository.split('/').joinToString("/") { component(it) }
        val root = json("https://huggingface.co/api/models/$path${if (revision == null) "" else "/revision/$revision"}?blobs=true").first.asJsonObject
        var model = parseModel(root)
        if (model.id != repository || (revision != null && model.revision != revision)) fail(CatalogReason.METADATA_INVALID)
        val pinned = model.revision ?: fail(CatalogReason.METADATA_INVALID)
        if (!pinned.matches(Regex("[a-f0-9]{40}"))) fail(CatalogReason.METADATA_INVALID)
        model = enrich(model)
        val files = root.getAsJsonArray("siblings") ?: JsonArray()
        if (files.size() > 10_000) fail(CatalogReason.METADATA_INVALID)
        val artifacts = files.mapNotNull { element ->
            val file = element.asJsonObject; val name = text(file, "rfilename") ?: return@mapNotNull null
            if (!weightFile(name)) return@mapNotNull null
            val lfs = file.get("lfs")?.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
            val hash = text(lfs, "sha256") ?: return@mapNotNull null
            val size = number(lfs, "size")
            ModelArtifact(model.id, pinned, name, size, hash, model.license, model.gated, model.modalities, model.capabilities)
        }
        return ResolvedModel(model, artifacts)
    }
    private suspend fun enrich(model: HubModel): HubModel {
        if ((ModelCapability.UNKNOWN !in model.capabilities && model.task != null) || model.baseModels.isEmpty()) return model
        return try {
            val base = model.baseModels.first(); validateRepo(base)
            val metadata = baseClaims[base] ?: parseModel(json("https://huggingface.co/api/models/${base.split('/').joinToString("/") { component(it) }}").first.asJsonObject).also {
                if (baseClaims.size >= 64) baseClaims.clear()
                baseClaims[base] = it.copy(files = emptyList(), baseModels = emptyList())
            }
            val capabilities = model.capabilities + metadata.capabilities
            val modalities = model.modalities + metadata.modalities
            model.copy(task = model.task ?: metadata.task,
                modalities = if (modalities.size > 1) modalities - Modality.UNKNOWN else modalities,
                capabilities = if (capabilities.size > 1) capabilities - ModelCapability.UNKNOWN else capabilities)
        } catch (e: CancellationException) { throw e } catch (_: Exception) { model }
    }
    private suspend fun json(url: String): Pair<JsonElement, String?> {
        val context = currentCoroutineContext()
        return runInterruptible(Dispatchers.IO) {
            transport.open(url, authHeaders(credentials)).use { response ->
                status(response)
                val output = ByteArrayOutputStream(); val buffer = ByteArray(16_384)
                while (true) {
                    context.ensureActive()
                    val n = response.body.read(buffer); if (n < 0) break
                    if (n > 4_194_304 - output.size()) fail(CatalogReason.METADATA_INVALID)
                    output.write(buffer, 0, n)
                }
                try {
                    val raw = Charsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                        .decode(java.nio.ByteBuffer.wrap(output.toByteArray())).toString()
                    val reader = com.google.gson.stream.JsonReader(java.io.StringReader(raw))
                    reader.setStrictness(Strictness.STRICT); reader.setNestingLimit(64)
                    val json = JsonParser.parseReader(reader)
                    if (reader.peek() != com.google.gson.stream.JsonToken.END_DOCUMENT) fail(CatalogReason.METADATA_INVALID)
                    val next = response.header("Link")?.let { Regex("<([^>]+)>;\\s*rel=\"next\"").find(it)?.groupValues?.get(1) }
                    json to next
                } catch (e: CatalogException) { throw e } catch (_: Exception) { fail(CatalogReason.METADATA_INVALID) }
            }
        }
    }
    private fun parseModel(root: JsonObject): HubModel {
        val id = text(root, "id") ?: text(root, "modelId") ?: fail(CatalogReason.METADATA_INVALID); validateRepo(id)
        val tags = strings(root.get("tags")).toSet()
        val card = root.get("cardData")?.takeIf { it.isJsonObject }?.asJsonObject
        val task = text(root, "pipeline_tag") ?: card?.let { text(it, "pipeline_tag") }
        val all = tags + listOfNotNull(task)
        val capability = linkedSetOf<ModelCapability>(); val modalities = linkedSetOf<Modality>()
        fun match(tag: String, cap: ModelCapability, vararg mods: Modality) { if (tag in all) { capability += cap; modalities += mods } }
        match("text-generation", ModelCapability.TEXT_GENERATION, Modality.TEXT)
        match("image-text-to-text", ModelCapability.TEXT_GENERATION, Modality.TEXT, Modality.IMAGE)
        if ("image-text-to-text" in all) capability += ModelCapability.VISION
        match("feature-extraction", ModelCapability.EMBEDDINGS, Modality.TEXT)
        match("sentence-similarity", ModelCapability.EMBEDDINGS, Modality.TEXT)
        match("text-classification", ModelCapability.CLASSIFICATION, Modality.TEXT)
        match("translation", ModelCapability.TRANSLATION, Modality.TEXT)
        match("automatic-speech-recognition", ModelCapability.SPEECH_RECOGNITION, Modality.AUDIO)
        match("text-to-speech", ModelCapability.SPEECH_SYNTHESIS, Modality.TEXT, Modality.AUDIO)
        match("text-to-image", ModelCapability.IMAGE_GENERATION, Modality.TEXT, Modality.IMAGE)
        match("text2text-generation", ModelCapability.TEXT_GENERATION, Modality.TEXT)
        match("summarization", ModelCapability.SUMMARIZATION, Modality.TEXT)
        match("question-answering", ModelCapability.QUESTION_ANSWERING, Modality.TEXT)
        match("token-classification", ModelCapability.CLASSIFICATION, Modality.TEXT)
        match("zero-shot-classification", ModelCapability.CLASSIFICATION, Modality.TEXT)
        match("fill-mask", ModelCapability.TEXT_GENERATION, Modality.TEXT)
        match("image-classification", ModelCapability.VISION, Modality.IMAGE)
        match("object-detection", ModelCapability.VISION, Modality.IMAGE)
        match("image-segmentation", ModelCapability.VISION, Modality.IMAGE)
        match("image-to-text", ModelCapability.VISION, Modality.IMAGE)
        match("visual-question-answering", ModelCapability.VISION, Modality.TEXT, Modality.IMAGE)
        match("image-to-image", ModelCapability.IMAGE_GENERATION, Modality.IMAGE)
        match("text-to-video", ModelCapability.VIDEO_GENERATION, Modality.TEXT, Modality.VIDEO)
        match("image-to-video", ModelCapability.VIDEO_GENERATION, Modality.IMAGE, Modality.VIDEO)
        match("video-classification", ModelCapability.VISION, Modality.VIDEO)
        match("video-text-to-text", ModelCapability.TEXT_GENERATION, Modality.TEXT, Modality.VIDEO)
        match("audio-classification", ModelCapability.CLASSIFICATION, Modality.AUDIO)
        match("text-to-audio", ModelCapability.SPEECH_SYNTHESIS, Modality.TEXT, Modality.AUDIO)
        match("audio-text-to-text", ModelCapability.TEXT_GENERATION, Modality.TEXT, Modality.AUDIO)
        for (tag in listOf("code", "code-generation", "coding")) match(tag, ModelCapability.CODING, Modality.TEXT)
        match("reasoning", ModelCapability.REASONING, Modality.TEXT)
        for (tag in listOf("tool-use", "function-calling")) match(tag, ModelCapability.TOOL_USE, Modality.TEXT)
        if ("any-to-any" in all) modalities += Modality.MULTIMODAL
        if (capability.isEmpty()) capability += ModelCapability.UNKNOWN
        if (modalities.isEmpty()) modalities += Modality.UNKNOWN
        val bases = card?.get("base_model")?.let(::strings).orEmpty().ifEmpty {
            tags.filter { it.startsWith("base_model:") && !it.startsWith("base_model:finetune:") && !it.startsWith("base_model:quantized:") }.map { it.removePrefix("base_model:") }
        }.take(8)
        val files = root.getAsJsonArray("siblings")?.also { if (it.size() > 10_000) fail(CatalogReason.METADATA_INVALID) }
            ?.mapNotNull { text(it.asJsonObject, "rfilename") }.orEmpty()
        return HubModel(id, text(root, "sha"), card?.let { text(it, "license") } ?: tags.firstOrNull { it.startsWith("license:") }?.removePrefix("license:"),
            root.get("gated")?.let { !it.isJsonNull && it.toString() != "false" } ?: false,
            task, tags, modalities, capability, files, number(root, "downloads"), number(root, "likes"), bases, text(root, "lastModified")?.let { runCatching { java.time.Instant.parse(it).toEpochMilli() }.getOrDefault(0L) } ?: 0L)
    }
    private fun strings(value: JsonElement?): List<String> {
        val result = when { value == null || value.isJsonNull -> emptyList(); value.isJsonArray -> {
            if (value.asJsonArray.size() > 512) fail(CatalogReason.METADATA_INVALID)
            value.asJsonArray.map { it.asString }
        }; value.isJsonPrimitive -> listOf(value.asString); else -> emptyList() }
        if (result.any { it.length > 256 }) fail(CatalogReason.METADATA_INVALID)
        return result
    }
    private fun text(root: JsonObject, key: String): String? = root.get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
    private fun number(root: JsonObject, key: String): Long {
        val value = root.get(key) ?: return 0
        if (value.isJsonNull) return 0
        return value.takeIf { it.isJsonPrimitive }?.asString?.toLongOrNull() ?: fail(CatalogReason.METADATA_INVALID)
    }
}
internal fun weightFile(path: String) = path.substringAfterLast('.').lowercase() in setOf("litertlm", "gguf", "tflite", "onnx", "safetensors", "bin")
