package com.federis.edge.rag

import com.federis.edge.*
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** Host owns tokenizer, exact licensed weights and CPU/GPU runtime. It must remain offline. */
fun interface LocalEmbeddingRuntime {
    suspend fun embed(text: String, limits: Limits): FloatArray
}

/** Register on a signed LOCAL route. FederisEdge guards/audits before this adapter sees text. */
class LocalEmbeddingProvider(
    id: String, modelId: String, val dimensions: Int, private val runtime: LocalEmbeddingRuntime
) : ModelProvider {
    override val descriptor = ProviderDescriptor(id, modelId, ProviderKind.LOCAL)
    init { require(id.isNotBlank() && modelId.isNotBlank() && dimensions in 1..4096) }
    override suspend fun execute(invocation: AuthorizedInvocation, output: OutputSink): ProviderReceipt {
        if (invocation.route.kind != ProviderKind.LOCAL || invocation.route.providerId != descriptor.id || invocation.route.modelId != descriptor.modelId)
            throw EdgeException(Reason.POLICY_DENIED)
        currentCoroutineContext().ensureActive()
        val vector = runtime.embed(invocation.input, invocation.limits)
        currentCoroutineContext().ensureActive()
        if (vector.size != dimensions || vector.any { !it.isFinite() } || vector.all { it == 0f })
            throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        // Vectors use the same bounded, buffered, output-guarded delivery path as completions.
        output.append(vector.joinToString(","))
        // Embedding vectors are not generated language tokens; their size is enforced in bytes.
        return ProviderReceipt(descriptor.id, descriptor.modelId, 0)
    }
}
