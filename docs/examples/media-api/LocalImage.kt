package com.federis.edge.examples

import com.federis.edge.*

/** Host securely decodes the authorized image into bounded RGB24 pixels; no encoded media parser is bundled. */
suspend fun describeLocalImage(feature: LocalImageFeature, edge: FederisEdge, width: Int, height: Int,
                               rgb: ByteArray, consent: Boolean): Completion {
    if (!consent) throw EdgeException(Reason.POLICY_DENIED)
    return feature.describe(edge, Rgb24Image(width, height, rgb), true)
}
