package com.federis.edge.vector

import com.federis.edge.Rgb24Image
import com.federis.edge.rag.VisualIndex
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.UUID

/** Bounded full-duration timeline sampling. No claim of decoding every video frame or motion/audio. */
class VideoTimeline(val durationMs:Long, val intervalMs:Long=1000) {
    init { require(durationMs in 1000..60000 && intervalMs in 500..5000) }
    fun positions():List<Long> = (0 until durationMs step intervalMs).toList()
}
fun interface LocalVideoFrames { suspend fun frameAt(timestampMs:Long):Rgb24Image }
data class VisualBatchItem(val assetId:UUID, val load:suspend ()->Rgb24Image)

/** Direct cross-modal ranking using a dedicated visual vector collection. Host owns selection,
 * decoding, user consent, source access and actual model runtime. Every frame is individually guarded. */
class DirectMediaSearch(private val index:VisualIndex) {
    suspend fun indexPhoto(asset:UUID,image:Rgb24Image,consent:Boolean)=index.index(MediaMoment(asset).documentId(),image,consent)
    suspend fun indexVideo(asset:UUID,timeline:VideoTimeline,source:LocalVideoFrames,consent:Boolean,progress:(Int,Int)->Unit={_,_->}):Int {
        require(consent)
        val positions=timeline.positions()
        for((i,time) in positions.withIndex()) {
            currentCoroutineContext().ensureActive(); val frame=source.frameAt(time)
            index.index(MediaMoment(asset,time).documentId(),frame,true); progress(i+1,positions.size)
        }
        return positions.size
    }
    /** Explicitly selected photos only. Each successful commit survives a later failure/cancel. */
    suspend fun indexBatch(items:List<VisualBatchItem>,consent:Boolean,progress:(Int,Int)->Unit={_,_->}):Int {
        require(consent && items.size in 1..12 && items.map { it.assetId }.distinct().size==items.size)
        for((i,item) in items.withIndex()) { currentCoroutineContext().ensureActive(); indexPhoto(item.assetId,item.load(),true); progress(i+1,items.size) }
        return items.size
    }
    suspend fun searchText(query:String,consent:Boolean,topK:Int=5)=index.searchText(query,consent,topK).map { MediaMatch(MediaMoment.parse(it.documentId),it.similarity) }
    suspend fun searchImage(image:Rgb24Image,consent:Boolean,topK:Int=5)=index.searchImage(image,consent,topK).map { MediaMatch(MediaMoment.parse(it.documentId),it.similarity) }
}
