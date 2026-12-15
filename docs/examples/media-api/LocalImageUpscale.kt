package com.federis.edge.examples

import com.federis.edge.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/*
 * Feasibility prototype for issue #12: a bounded image-to-image (upscaling) host adapter built only on the
 * public SDK contract. It does not bundle a runtime or weights. See docs/GENERATIVE_MEDIA_EVALUATION.md.
 *
 * The image never enters the text pipeline. The coordinator sees an opaque input ticket, the provider runs the
 * input guard, the runtime, an exact-dimension check and a mandatory output image guard inside the signed
 * invocation, and emits an opaque output ticket as its only text. Denials are therefore audited by the normal
 * coordinator path, and the generated image is released only for an approved completion carrying that ticket.
 */

/** Mandatory host check on generated pixels, given the authorized source. Must be offline and side-effect free. */
fun interface ImageOutputGuard { suspend fun allows(source: Rgb24Image, output: Rgb24Image): Boolean }

/** Independently licensed, preloaded image-to-image runtime. Offline, cancellable, and returns exactly `factor`x pixels. */
fun interface LocalImageUpscaleRuntime { suspend fun upscale(image: Rgb24Image, factor: Int, limits: Limits): Rgb24Image }

sealed interface ImageCompletion {
    val requestId: UUID
    class Approved(override val requestId: UUID, val image: Rgb24Image, val policyRevision: Long, val providerId: String, val modelId: String) : ImageCompletion
    data class Denied(override val requestId: UUID, val reason: Reason) : ImageCompletion
}

/** One signed LOCAL upscaling route with a fixed integer factor. Output must also fit [Rgb24Image] bounds. */
class GovernedImageUpscale(route: Route, purpose: String, classification: String, val factor: Int,
                           private val inputGuard: ImageContentGuard, private val outputGuard: ImageOutputGuard,
                           private val runtime: LocalImageUpscaleRuntime, limits: Limits = Limits()) {
    private val feature = LocalFeature(route, purpose, classification, limits)
    init { if (factor !in 2..4) throw EdgeException(Reason.CONFIG_INVALID) }

    private class Ticket(val input: Rgb24Image) {
        val id = "image-in-${UUID.randomUUID()}"
        val outputId = "image-out-${UUID.randomUUID()}"
        val consumed = AtomicBoolean(false)
        val output = AtomicReference<Rgb24Image?>(null)
    }
    private val active = AtomicReference<Ticket?>(null)

    private val adapter = object : ModelProvider {
        override val descriptor = ProviderDescriptor(route.providerId, route.modelId, ProviderKind.LOCAL)
        override suspend fun execute(invocation: AuthorizedInvocation, output: OutputSink): ProviderReceipt {
            val ticket = active.get() ?: throw EdgeException(Reason.POLICY_DENIED)
            if (invocation.route != feature.route || invocation.input != ticket.id || !ticket.consumed.compareAndSet(false, true))
                throw EdgeException(Reason.POLICY_DENIED)
            if (!guarded { inputGuard.allows(ticket.input) }) throw EdgeException(Reason.GUARD_BLOCKED)
            currentCoroutineContext().ensureActive()
            val result = runtime.upscale(ticket.input, factor, invocation.limits)
            currentCoroutineContext().ensureActive()
            if (result.width != ticket.input.width * factor || result.height != ticket.input.height * factor) throw EdgeException(Reason.RESOURCE_LIMIT)
            if (!guarded { outputGuard.allows(ticket.input, result) }) throw EdgeException(Reason.GUARD_BLOCKED)
            currentCoroutineContext().ensureActive()
            if (!ticket.output.compareAndSet(null, result)) throw EdgeException(Reason.POLICY_DENIED)
            output.append(ticket.outputId)
            return ProviderReceipt(descriptor.id, descriptor.modelId, 1)
        }
    }

    fun configuration(): EdgeConfig = feature.configuration()
    fun providers(): Map<String, ModelProvider> = mapOf(adapter.descriptor.id to adapter)

    /** Nothing is staged without explicit consent; oversized results are refused before any runtime work. */
    suspend fun upscale(edge: FederisEdge, image: Rgb24Image, consent: Boolean): ImageCompletion {
        if (!consent) throw EdgeException(Reason.POLICY_DENIED)
        val w = image.width.toLong() * factor; val h = image.height.toLong() * factor
        if (w > 1024 || h > 1024 || w * h > 262_144) throw EdgeException(Reason.RESOURCE_LIMIT)
        val ticket = Ticket(image)
        if (!active.compareAndSet(null, ticket)) throw EdgeException(Reason.RESOURCE_LIMIT)
        try {
            return when (val result = edge.generate(feature.request(ticket.id))) {
                is Completion.Denied -> ImageCompletion.Denied(result.requestId, result.reason)
                is Completion.Approved -> {
                    currentCoroutineContext().ensureActive()
                    val released = ticket.output.get()
                    if (released == null || result.text != ticket.outputId || result.providerId != adapter.descriptor.id ||
                        result.modelId != adapter.descriptor.modelId) throw EdgeException(Reason.POLICY_DENIED)
                    ImageCompletion.Approved(result.requestId, released, result.policyRevision, result.providerId, result.modelId)
                }
            }
        } finally { ticket.output.set(null); active.compareAndSet(ticket, null) }
    }

    private suspend fun guarded(check: suspend () -> Boolean): Boolean =
        try { check() } catch (e: CancellationException) { throw e } catch (e: EdgeException) { throw e } catch (_: Exception) { throw EdgeException(Reason.GUARD_UNAVAILABLE) }
}

/** Deterministic, model-free CPU reference. Used for tests and as the benchmark baseline, never as a quality claim. */
object NearestNeighbourUpscaleRuntime : LocalImageUpscaleRuntime {
    override suspend fun upscale(image: Rgb24Image, factor: Int, limits: Limits): Rgb24Image {
        val src = image.pixels; val w = image.width * factor; val h = image.height * factor
        val out = ByteArray(w * h * 3)
        for (y in 0 until h) {
            if (y % 64 == 0) currentCoroutineContext().ensureActive()
            val row = (y / factor) * image.width
            for (x in 0 until w) System.arraycopy(src, (row + x / factor) * 3, out, (y * w + x) * 3, 3)
        }
        return Rgb24Image(w, h, out)
    }
}
