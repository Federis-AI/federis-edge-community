package com.federis.edge.examples

import com.federis.edge.*

/** Host supplies an authorized/captured PCM16 clip and an already verified local coordinator.
 * Register feature.configuration() and feature.providers() during signed initialization. */
suspend fun transcribeLocalClip(feature: LocalAudioFeature, edge: FederisEdge, pcm16Mono16kHz: ByteArray,
                                consent: Boolean): Completion {
    if (!consent) throw EdgeException(Reason.POLICY_DENIED)
    return feature.transcribe(edge, Pcm16AudioClip(pcm16Mono16kHz), true)
}
