package com.federis.edge

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** One bounded, immutable PCM16 little-endian mono clip at 16 kHz. No capture or decoding. */
class Pcm16AudioClip(bytes: ByteArray) {
    init { if (bytes.size !in 2..480_000 || bytes.size % 2 != 0) deny(Reason.RESOURCE_LIMIT) }
    private val content = bytes.copyOf()
    val samples: Int get() = content.size / 2
    val sampleRateHz: Int get() = 16_000
    val pcmLittleEndian: ByteArray get() = content.copyOf()
}

/** Mandatory host audio-content guard; the text coordinator inspects only the opaque ticket. */
fun interface AudioContentGuard { suspend fun allows(clip: Pcm16AudioClip): Boolean }

/** Independently licensed, preloaded host runtime. Must remain offline and honor output limits/cancellation. */
fun interface LocalAudioTextRuntime { suspend fun transcribe(clip: Pcm16AudioClip, limits: Limits, output: OutputSink): Int }

/** Bounded one-shot local audio-to-text adapter through the normal signed coordinator and audit path. */
class LocalAudioFeature(route: Route, purpose: String, classification: String, audioGuard: AudioContentGuard,
                        runtime: LocalAudioTextRuntime, limits: Limits = Limits()) {
    private val media = LocalMediaTicketFeature(route, purpose, classification, limits, "audio", audioGuard::allows, runtime::transcribe)
    fun configuration(): EdgeConfig = media.configuration()
    fun providers(): Map<String, ModelProvider> = media.providers()
    suspend fun transcribe(edge: FederisEdge, clip: Pcm16AudioClip, consent: Boolean): Completion = media.execute(edge, clip, consent)
}

/** Shared one-shot ticket boundary; only validated immutable types are admitted by public wrappers. */
internal class LocalMediaTicketFeature<T : Any>(route: Route, purpose: String, classification: String, limits: Limits,
    private val type: String, private val guard: suspend (T) -> Boolean, private val runtime: suspend (T, Limits, OutputSink) -> Int) {
    private val feature = LocalFeature(route, purpose, classification, limits)
    private class Ticket<T>(val id: String, val content: T, val consumed: AtomicBoolean = AtomicBoolean(false))
    private val active = AtomicReference<Ticket<T>?>(null)
    private val adapter = object : ModelProvider {
        override val descriptor = ProviderDescriptor(route.providerId, route.modelId, ProviderKind.LOCAL)
        override suspend fun execute(invocation: AuthorizedInvocation, output: OutputSink): ProviderReceipt {
            val ticket = active.get() ?: deny(Reason.POLICY_DENIED)
            if (invocation.route != feature.route || invocation.input != ticket.id || !ticket.consumed.compareAndSet(false, true)) deny(Reason.POLICY_DENIED)
            currentCoroutineContext().ensureActive()
            val allowed = try { guard(ticket.content) } catch (e: CancellationException) { throw e } catch (_: Exception) { deny(Reason.GUARD_UNAVAILABLE) }
            if (!allowed) deny(Reason.GUARD_BLOCKED)
            currentCoroutineContext().ensureActive()
            val tokens = runtime(ticket.content, invocation.limits, output)
            currentCoroutineContext().ensureActive()
            if (tokens !in 0..invocation.limits.maxOutputTokens) deny(Reason.RESOURCE_LIMIT)
            return ProviderReceipt(descriptor.id, descriptor.modelId, tokens)
        }
    }

    fun configuration(): EdgeConfig = feature.configuration()
    fun providers(): Map<String, ModelProvider> = mapOf(adapter.descriptor.id to adapter)

    /** No attachment is staged or sent without explicit host consent. Text guards see only a ticket. */
    suspend fun execute(edge: FederisEdge, content: T, consent: Boolean): Completion {
        if (!consent) deny(Reason.POLICY_DENIED)
        val ticket = Ticket("$type-${UUID.randomUUID()}", content)
        if (!active.compareAndSet(null, ticket)) deny(Reason.RESOURCE_LIMIT)
        return try {
            val result = edge.generate(feature.request(ticket.id))
            currentCoroutineContext().ensureActive()
            if (result is Completion.Approved && (!ticket.consumed.get() || result.providerId != adapter.descriptor.id || result.modelId != adapter.descriptor.modelId))
                deny(Reason.POLICY_DENIED)
            result
        } finally { active.compareAndSet(ticket, null) }
    }
}
