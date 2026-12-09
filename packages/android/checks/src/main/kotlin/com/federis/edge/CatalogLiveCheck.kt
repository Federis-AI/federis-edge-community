package com.federis.edge.checks

import com.federis.edge.catalog.*

/** Separately opted-in metadata check. No model weights, inference, credentials or device profile upload. */
suspend fun catalogLiveCheck() {
    val catalog = HuggingFaceCatalog()
    val page = catalog.listModels(CatalogQuery(search = "gemma-4-E2B", limit = 2), networkAuthorized = true)
    check(page.models.isNotEmpty())
    val selected = page.models.first { it.id == "litert-community/gemma-4-E2B-it-litert-lm" }
    val details = catalog.resolveModel(selected.id, networkAuthorized = true, revision = selected.revision)
    val generic = details.artifacts.single { it.filename == "gemma-4-E2B-it.litertlm" }
    check(generic.sizeBytes > 1_000_000_000 && generic.sha256.length == 64)
    check(ModelCapability.TEXT_GENERATION in details.model.capabilities)
    println("PASS: live Hub metadata: ${details.model.id}@${details.model.revision}; ${details.artifacts.size} pinned weight variants; ${generic.sizeBytes} bytes; ${details.model.modalities}. No weights downloaded or device compatibility established.")
}
