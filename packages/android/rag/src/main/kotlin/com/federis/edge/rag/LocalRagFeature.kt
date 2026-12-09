package com.federis.edge.rag

import com.federis.edge.*

/** Two explicitly selected, distinct LOCAL routes for one document security domain. No model loading or networking. */
class LocalRagFeature(val embeddingRoute: Route, val answerRoute: Route, val dimensions: Int,
                      val purpose: String, val classification: String, val limits: Limits = Limits()) {
    private val embedFeature = LocalFeature(embeddingRoute, purpose, classification, limits)
    private val askFeature = LocalFeature(answerRoute, purpose, classification, limits)
    init {
        if (embeddingRoute.id == answerRoute.id || embeddingRoute.providerId == answerRoute.providerId || dimensions !in 1..4096)
            throw EdgeException(Reason.CONFIG_INVALID)
    }
    fun configuration(): EdgeConfig = askFeature.configuration().copy(allowedRoutes = setOf(embeddingRoute.id, answerRoute.id))
    fun providers(embeddingRuntime: LocalEmbeddingRuntime, answerRuntime: LocalRuntime): Map<String, ModelProvider> =
        mapOf(embeddingRoute.providerId to LocalEmbeddingProvider(embeddingRoute.providerId, embeddingRoute.modelId, dimensions, embeddingRuntime)) +
            askFeature.providers(answerRuntime)

    /** Coordinator must already have authenticated and activated its separately signed policy. */
    fun openSession(edge: FederisEdge, access: DocumentAccess, ragLimits: RagLimits = RagLimits(), store: RagIndexStore? = null): LocalRag =
        LocalRag(edge, embedFeature.route.id, descriptor(embeddingRoute), dimensions, askFeature.route.id, descriptor(answerRoute),
            purpose, classification, access, ragLimits, store)

    private fun descriptor(route: Route) = ProviderDescriptor(route.providerId, route.modelId, ProviderKind.LOCAL)
}
