package com.federis.edge

/** One explicit offline feature. Configuration only narrows an independently signed policy. */
class LocalFeature(val route: Route, val purpose: String, val classification: String, val limits: Limits = Limits()) {
    init {
        if (route.kind != ProviderKind.LOCAL || route.endpoint != null ||
            !listOf(route.id, route.providerId, route.modelId, purpose, classification).all(::validId)) deny(Reason.CONFIG_INVALID)
        limits.validate()
    }

    /** Does not select, load or download a model. */
    fun configuration(): EdgeConfig = EdgeConfig(route.id, setOf(route.id), setOf(purpose), setOf(classification), offline = true, limits = limits)

    fun request(prompt: String): Request = Request(prompt, purpose, classification, route.id, authorizeCloud = false)

    fun providers(runtime: LocalRuntime): Map<String, ModelProvider> = mapOf(route.providerId to HostLocalProvider(route.providerId, route.modelId, runtime))
}
