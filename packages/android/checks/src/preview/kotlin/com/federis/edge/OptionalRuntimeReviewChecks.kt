package com.federis.edge.checks

import com.federis.edge.catalog.CatalogReason

internal val expectedOwnerScopeDenial = CatalogReason.LICENSE_NOT_REVIEWED
/** Held runtime is absent from this distribution and is tested only within its private build. */
internal fun optionalRuntimeReviewChecks():Int = 0
