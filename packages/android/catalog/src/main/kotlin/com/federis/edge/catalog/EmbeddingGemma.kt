package com.federis.edge.catalog

/** Reviewed publisher metadata; still requires explicit host download consent. */
object EmbeddingGemma {
    val text270m = ModelArtifact("litert-community/embeddinggemma-2-text-270m-litert-lm", "9be6e8b90982095dc05c2bd162e4b954ee4dbac7", "embeddinggemma-2-text-270m.litertlm", 164626432, "2d079ee2f6f066b1f368e8d7c819f55214eaef1d0513b312321901f30ab286fb", "apache-2.0", false, setOf(Modality.TEXT), setOf(ModelCapability.EMBEDDINGS))
    val textVision440m = ModelArtifact("litert-community/embeddinggemma-2-text-vision-440m-litert-lm", "538e6574db281b4fe17993a3212f10c73bd678c6", "embeddinggemma-2-text-vision-440m.litertlm", 387710976, "92dcbea108899e5d6e30d919b0744f90d9967e80c67a4ab5503ac16d54f62eb0", "apache-2.0", false, setOf(Modality.TEXT, Modality.IMAGE), setOf(ModelCapability.EMBEDDINGS))
}
