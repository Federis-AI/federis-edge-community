package com.federis.edge

/** Host supplies the independently licensed runtime and pre-provisioned model. No download/fallback. */
fun interface LocalRuntime {
    suspend fun generate(input: String, limits: Limits, output: OutputSink): Int
}
class HostLocalProvider(id: String, modelId: String, private val runtime: LocalRuntime) : ModelProvider {
    override val descriptor = ProviderDescriptor(id, modelId, ProviderKind.LOCAL)
    override suspend fun execute(invocation: AuthorizedInvocation, output: OutputSink): ProviderReceipt {
        if (invocation.route.providerId != descriptor.id || invocation.route.modelId != descriptor.modelId || invocation.route.kind != ProviderKind.LOCAL) deny(Reason.POLICY_DENIED)
        val tokens = runtime.generate(invocation.input, invocation.limits, output)
        if (tokens !in 0..invocation.limits.maxOutputTokens) deny(Reason.RESOURCE_LIMIT)
        return ProviderReceipt(descriptor.id, descriptor.modelId, tokens)
    }
}
/** Deterministic literal checks; this is a configurable guard, not universal safety coverage. */
class LiteralBlockGuard(override val id: String, blockedTerms: Collection<String>, private val ignoreCase: Boolean = true) : Guardrail {
    private val terms = blockedTerms.toList()
    init { require(id.isNotBlank() && terms.isNotEmpty() && terms.size <= 128 && terms.all { it.isNotEmpty() && it.length <= 256 }) }
    override suspend fun inspect(text: String, context: TrustedContext): GuardDecision =
        if (terms.any { text.contains(it, ignoreCase) }) GuardDecision.Block else GuardDecision.Permit
}
/** Ordered literal redaction is idempotent only when replacement does not contain any source term. */
class LiteralRedactionGuard(override val id: String, replacements: Map<String, String>) : Guardrail {
    private val rules = replacements.toList()
    init {
        require(id.isNotBlank() && rules.isNotEmpty() && rules.size <= 128)
        require(rules.all { (source, replacement) -> source.isNotEmpty() && source.length <= 256 && replacement.length <= 256 && rules.none { replacement.contains(it.first) } })
    }
    override suspend fun inspect(text: String, context: TrustedContext): GuardDecision {
        var result = text
        for ((source, replacement) in rules) result = result.replace(source, replacement)
        return if (result == text) GuardDecision.Permit else GuardDecision.Transform(result)
    }
}
