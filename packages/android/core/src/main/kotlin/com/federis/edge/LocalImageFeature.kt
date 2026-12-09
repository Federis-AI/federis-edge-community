package com.federis.edge

/** Host-decoded packed RGB8 (sRGB), row-major, no padding or metadata. Bounded and immutable. */
class Rgb24Image(val width: Int, val height: Int, bytes: ByteArray) {
    init {
        if (width !in 1..1024 || height !in 1..1024 || width.toLong() * height > 262_144 ||
            width.toLong() * height * 3 != bytes.size.toLong()) deny(Reason.RESOURCE_LIMIT)
    }
    private val content = bytes.copyOf()
    val pixels: ByteArray get() = content.copyOf()
}

/** Mandatory host vision-content guard. Encoded images and untrusted decoding are outside this contract. */
fun interface ImageContentGuard { suspend fun allows(image: Rgb24Image): Boolean }

/** Independently licensed preloaded local OCR/vision adapter; never network implicitly. */
fun interface LocalImageTextRuntime { suspend fun describe(image: Rgb24Image, limits: Limits, output: OutputSink): Int }

/** One signed LOCAL image-to-buffered-text route, using the same guarded one-use attachment boundary as audio. */
class LocalImageFeature(route: Route, purpose: String, classification: String, imageGuard: ImageContentGuard,
                        runtime: LocalImageTextRuntime, limits: Limits = Limits()) {
    private val media = LocalMediaTicketFeature(route, purpose, classification, limits, "image", imageGuard::allows, runtime::describe)
    fun configuration(): EdgeConfig = media.configuration()
    fun providers(): Map<String, ModelProvider> = media.providers()
    suspend fun describe(edge: FederisEdge, image: Rgb24Image, consent: Boolean): Completion = media.execute(edge, image, consent)
}
