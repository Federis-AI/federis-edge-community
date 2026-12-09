package com.federis.edge

/** Additional host/platform pressure checks; these only narrow signed resource permissions. */
interface RuntimeResourceProbe : ResourceProbe {
    val samplingIntervalMs: Long
    suspend fun checkRuntimeResources(route: Route, limits: Limits)
}

/** Pure validation shared by platform telemetry and executable tests; no fabricated idle values. */
object AcceleratorResourceGuard {
    fun checkSample(gpuPercent: Double?, npuPercent: Double?, sampledAtMillis: Long, nowMillis: Long,
                    maximumGpu: Double?, maximumNpu: Double?, maxAgeMs: Long) {
        require(maxAgeMs in 100..5000 && listOfNotNull(maximumGpu, maximumNpu).all { it.isFinite() && it in 0.0..100.0 })
        if (sampledAtMillis < 0 || nowMillis < 0 || nowMillis - sampledAtMillis !in 0..maxAgeMs) throw EdgeException(Reason.RESOURCE_LIMIT)
        fun acceptable(value: Double?, maximum: Double?) = maximum == null ||
            value != null && value.isFinite() && value in 0.0..100.0 && value <= maximum
        if (!acceptable(gpuPercent, maximumGpu) || !acceptable(npuPercent, maximumNpu)) throw EdgeException(Reason.RESOURCE_LIMIT)
    }
}
