package com.federis.edge.vector

import com.federis.edge.Completion
import com.federis.edge.EdgeException
import com.federis.edge.rag.LocalDocument
import com.federis.edge.rag.RagIndexStats
import java.util.UUID

/** Opaque asset ID plus sampled timestamp; no filesystem name or URI in the SDK index identifier. */
data class MediaMoment(val assetId: UUID, val timestampMs: Long? = null) {
    init { require(timestampMs == null || timestampMs in 0..600_000) }
    internal fun documentId() = "m_${assetId}_${timestampMs ?: "photo"}"
    companion object {
        internal fun parse(id: String): MediaMoment {
            val parts=id.split('_'); require(parts.size==3 && parts[0]=="m")
            return MediaMoment(UUID.fromString(parts[1]),if(parts[2]=="photo") null else parts[2].toLong())
        }
    }
}
data class MediaMatch(val moment: MediaMoment, val similarity: Double)

/** Wrap a dedicated private AndroidLocalRag collection. The host obtains each caption through a
 * governed image route and owns picker consent, source mapping, decoding, and media access.
 * This ranks text captions, not pixels, continuous video, or audio. */
class AndroidSemanticMediaSearch(private val rag: AndroidLocalRag) {
    suspend fun index(moment: MediaMoment, caption: Completion, consent: Boolean): RagIndexStats {
        require(consent)
        val approved=when(caption) { is Completion.Approved -> caption; is Completion.Denied -> throw EdgeException(caption.reason) }
        require(approved.text.isNotBlank() && approved.text.toByteArray(Charsets.UTF_8).size<=4096)
        return rag.index(LocalDocument(moment.documentId(),approved.text,"private"))
    }
    suspend fun search(query: String, consent: Boolean): List<MediaMatch> {
        require(consent && query.isNotBlank() && query.toByteArray(Charsets.UTF_8).size<=2048)
        return rag.search(query).map { MediaMatch(MediaMoment.parse(it.documentId),it.similarity) }
    }
    suspend fun remove(moment: MediaMoment)=rag.remove(moment.documentId())
    suspend fun clear()=rag.clear()
}
