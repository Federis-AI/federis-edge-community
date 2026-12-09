package com.federis.edge.rag

import com.federis.edge.*
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.CancellationException

/** Host-provided direct image encoder in the same vector space as its text encoder. */
fun interface LocalVisualEmbeddingRuntime { suspend fun embed(image: Rgb24Image, limits: Limits): FloatArray }

/** No captions or implicit cloud routes; both modalities use signed, audited local invocations. */
class VisualEmbeddingFeature(val imageRoute: Route, val textRoute: Route, val dimensions: Int,
                             val purpose: String, val classification: String, imageGuard: ImageContentGuard,
                             imageRuntime: LocalVisualEmbeddingRuntime, textRuntime: LocalEmbeddingRuntime,
                             private val limits: Limits = Limits(maxOutputBytes=65536)) {
    init {
        require(dimensions in 1..768 && imageRoute.kind==ProviderKind.LOCAL && textRoute.kind==ProviderKind.LOCAL && imageRoute.id!=textRoute.id && imageRoute.providerId!=textRoute.providerId && imageRoute.modelId==textRoute.modelId && classification=="private")
    }
    private val image=LocalImageFeature(imageRoute,purpose,classification,imageGuard,LocalImageTextRuntime { pixels,cap,sink ->
        val vector=imageRuntime.embed(pixels,cap)
        currentCoroutineContext().ensureActive()
        if(vector.size!=dimensions || vector.any { !it.isFinite() } || vector.all { it==0f }) throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        sink.append(vector.joinToString(",")); 0
    },limits)
    private val text=LocalEmbeddingProvider(textRoute.providerId,textRoute.modelId,dimensions,textRuntime)
    private val local=LocalFeature(textRoute,purpose,classification,limits)
    fun configuration()=local.configuration().copy(allowedRoutes=setOf(imageRoute.id,textRoute.id))
    fun providers()=image.providers()+mapOf(textRoute.providerId to text)
    fun identity()=RagIndexIdentity(imageRoute.providerId,imageRoute.modelId,dimensions,purpose,classification,16,0)
    internal suspend fun imageVector(edge:FederisEdge,pixels:Rgb24Image,consent:Boolean)=parse(image.describe(edge,pixels,consent),imageRoute)
    internal suspend fun textVector(edge:FederisEdge,query:String,consent:Boolean):DoubleArray {
        require(consent && query.isNotBlank() && query.toByteArray().size<=2048)
        return parse(edge.generate(local.request(query)),textRoute)
    }
    private fun parse(result:Completion,route:Route):DoubleArray {
        val approved=when(result) { is Completion.Approved -> result; is Completion.Denied -> throw EdgeException(result.reason) }
        require(approved.modelId==route.modelId && approved.providerId==route.providerId)
        val values=approved.text.split(','); require(values.size==dimensions)
        return DoubleArray(dimensions){ values[it].toDouble() }.also { require(it.all(Double::isFinite) && it.any { v -> v!=0.0 }) }
    }
}

/** Direct pixel index backed by a dedicated encrypted host collection. No raw pixels stored. */
class VisualIndex(private val edge:FederisEdge,private val feature:VisualEmbeddingFeature,private val store:RagIndexStore,private val access:DocumentAccess) {
    init { require(store.identity==feature.identity()) }
    private suspend fun allowed(id:String,action:DocumentAction) {
        require(id.matches(Regex("[A-Za-z0-9_-]{1,64}")))
        val granted=try { access.authorize(id,action) } catch(e:CancellationException){throw e} catch(_:Exception){false}
        if(!granted) throw RagException(RagReason.ACCESS_DENIED)
    }
    suspend fun index(id:String,pixels:Rgb24Image,consent:Boolean):RagIndexStats {
        require(consent); allowed(id,DocumentAction.INDEX)
        val before=store.snapshot()
        if(id !in before.documents && before.documents.size>=store.storageLimits.maxDocuments) throw RagException(RagReason.RESOURCE_LIMIT)
        val vector=feature.imageVector(edge,pixels,true)
        currentCoroutineContext().ensureActive(); allowed(id,DocumentAction.INDEX)
        return store.replace(id,listOf(RagStoredChunk(id,0,"visual",vector)),before.revision).stats()
    }
    suspend fun searchText(query:String,consent:Boolean,topK:Int=5)=search(consent,topK) { feature.textVector(edge,query,true) }
    suspend fun searchImage(image:Rgb24Image,consent:Boolean,topK:Int=5)=search(consent,topK) { feature.imageVector(edge,image,true) }
    private suspend fun search(consent:Boolean,topK:Int,encode:suspend ()->DoubleArray):List<RagSource> {
        require(consent && topK in 1..16)
        val before=store.snapshot(); if(before.documents.isEmpty()) return emptyList()
        for(id in before.documents.keys) allowed(id,DocumentAction.READ)
        val query=RagStoredChunk("query",0,"visual",encode()).vectorCopy()
        val result=before.documents.entries.map { (id,chunks) ->
            currentCoroutineContext().ensureActive(); require(chunks.size==1); RagSource(id,0,chunks.single().cosine(query))
        }.sortedWith(compareByDescending<RagSource>{it.similarity}.thenBy{it.documentId}).take(topK)
        for(hit in result) allowed(hit.documentId,DocumentAction.READ)
        if(store.snapshot().revision!=before.revision) throw RagException(RagReason.STORAGE_CONFLICT)
        currentCoroutineContext().ensureActive(); return result
    }
}
