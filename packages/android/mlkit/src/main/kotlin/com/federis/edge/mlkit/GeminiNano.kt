package com.federis.edge.mlkit

import android.content.Context
import com.federis.edge.EdgeException
import com.federis.edge.Limits
import com.federis.edge.OutputSink
import com.federis.edge.Reason
import com.federis.edge.catalog.ManagedLocalRuntime
import com.google.mlkit.common.MlKit
import com.google.mlkit.genai.common.DownloadStatus
import com.google.mlkit.genai.common.FeatureStatus
import com.google.mlkit.genai.prompt.Candidate
import com.google.mlkit.genai.prompt.Generation
import com.google.mlkit.genai.prompt.TextPart
import com.google.mlkit.genai.prompt.generateContentRequest
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** AICore availability of the system-managed Gemini Nano model. */
enum class GeminiNanoStatus { AVAILABLE, DOWNLOADABLE, DOWNLOADING, UNAVAILABLE }

/**
 * Optional ML Kit Prompt API adapter. Nothing is initialized until the host calls [create] after explicit
 * user enablement. Gemini Nano is a system-managed model-family alias, not a pinned weight revision:
 * provenance and system-service traffic remain host trust decisions. Inference is reached only through
 * the SDK pipeline: wrap [load] in HostLocalProvider (route kind LOCAL).
 */
class GeminiNanoAdapter private constructor() {
    private val client = Generation.getClient()

    suspend fun status(): GeminiNanoStatus = when (client.checkStatus()) {
        FeatureStatus.AVAILABLE -> GeminiNanoStatus.AVAILABLE
        FeatureStatus.DOWNLOADABLE -> GeminiNanoStatus.DOWNLOADABLE
        FeatureStatus.DOWNLOADING -> GeminiNanoStatus.DOWNLOADING
        else -> GeminiNanoStatus.UNAVAILABLE
    }

    /** Explicit provisioning action; inference never downloads implicitly. [progress] receives downloaded bytes. */
    suspend fun download(progress: (Long) -> Unit) {
        if (status() != GeminiNanoStatus.DOWNLOADABLE) throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        client.download().collect { state ->
            when (state) {
                is DownloadStatus.DownloadStarted -> progress(0)
                is DownloadStatus.DownloadProgress -> progress(state.totalBytesDownloaded)
                is DownloadStatus.DownloadCompleted -> Unit
                is DownloadStatus.DownloadFailed -> throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
            }
        }
    }

    /** Each activation owns a separate client; closing it cannot invalidate this adapter's client. */
    suspend fun load(): GeminiNanoRuntime {
        if (status() != GeminiNanoStatus.AVAILABLE) throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        return GeminiNanoRuntime()
    }

    fun close() = client.close()

    companion object {
        fun create(context: Context): GeminiNanoAdapter {
            MlKit.initialize(context.applicationContext)
            return GeminiNanoAdapter()
        }
    }
}

/** SDK LocalRuntime over the ML Kit Prompt API. Output is buffered and delivered only via the SDK OutputSink. */
class GeminiNanoRuntime internal constructor() : ManagedLocalRuntime {
    private val client = Generation.getClient()

    override suspend fun generate(input: String, limits: Limits, output: OutputSink): Int {
        if (client.checkStatus() != FeatureStatus.AVAILABLE) throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        val request = generateContentRequest(TextPart(input)) {
            maxOutputTokens = limits.maxOutputTokens; candidateCount = 1; temperature = 0.2f; enableThinking = false
        }
        val response = client.generateContent(request)
        currentCoroutineContext().ensureActive()
        val candidate = response.candidates.singleOrNull() ?: throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        if (candidate.finishReason != Candidate.FinishReason.STOP && candidate.finishReason != Candidate.FinishReason.MAX_TOKENS) throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        val text = candidate.text
        // Re-tokenization is measured by AICore; generation itself is capped by maxOutputTokens.
        val tokens = client.countTokens(generateContentRequest(TextPart(text)) {}).totalTokens
        if (tokens !in 0..limits.maxOutputTokens) throw EdgeException(Reason.RESOURCE_LIMIT)
        output.append(text)
        return tokens
    }

    override suspend fun close() = client.close()
}
