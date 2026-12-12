package com.federis.edge.catalog

import com.federis.edge.DeviceHardware

/** How well an artifact is expected to run on this device, best first. */
enum class RecommendationTier { SMOOTH, USABLE, UNKNOWN, TOO_HEAVY, UNSUPPORTED }
enum class PerformanceEvidence { ESTIMATED, MEASURED_ON_DEVICE }

/**
 * Host-measured effective memory bandwidth (for example from AndroidPerformanceCalibrator).
 * Token generation on phones is dominated by streaming model weights from memory, so this is
 * the input to the decode-speed estimate. The host keys and caches it by [deviceFingerprint].
 */
data class DevicePerformanceProfile(val deviceFingerprint: String, val memoryBandwidthBytesPerSecond: Long, val measuredAtMillis: Long) {
    init { require(deviceFingerprint.isNotBlank() && memoryBandwidthBytesPerSecond > 0 && measuredAtMillis >= 0) }
}

/** Decode throughput the host observed for one artifact and backend on this device. */
data class MeasuredThroughput(val artifactSha256: String, val artifactSizeBytes: Long, val backend: Accelerator, val tokensPerSecond: Double) {
    init { require(artifactSha256.matches(Regex("[a-f0-9]{64}")) && artifactSizeBytes > 0 && tokensPerSecond.isFinite() && tokensPerSecond > 0) }
}

/**
 * [decodeEfficiency] scales calibrated bandwidth to effective decode bandwidth. Measured results
 * replace it per backend as soon as one exists. [minimumUsableTokensPerSecond] separates USABLE
 * from TOO_HEAVY.
 */
data class RecommendationThresholds(val smoothTokensPerSecond: Double = 15.0, val minimumUsableTokensPerSecond: Double = 3.0,
    val decodeEfficiency: Double = 1.0) {
    init { require(smoothTokensPerSecond > minimumUsableTokensPerSecond && minimumUsableTokensPerSecond > 0 && decodeEfficiency > 0 && decodeEfficiency <= 4) }
}

data class ModelRecommendation(val assessment: ModelAssessment, val tier: RecommendationTier, val tokensPerSecond: Double?,
    val evidence: PerformanceEvidence?, val reasons: List<String>) {
    val artifact: ModelArtifact get() = assessment.artifact
    val backend: Accelerator get() = assessment.backend
}

/**
 * Ranks artifacts for this device. Memory fit comes from [DeviceModelMatcher]; speed comes from a
 * measured result when one exists, otherwise from bandwidth divided by weight bytes per token
 * (the artifact size, a conservative upper bound on bytes read per decoded token).
 * Estimates never prove a model runs; only MEASURED_ON_DEVICE does.
 */
object ModelRecommender {
    fun recommend(artifacts: List<ModelArtifact>, device: DeviceHardware, runtime: RuntimeSupport, profile: DevicePerformanceProfile?,
                  measured: List<MeasuredThroughput> = emptyList(), throttled: Boolean = false,
                  thresholds: RecommendationThresholds = RecommendationThresholds()): List<ModelRecommendation> {
        val backends = runtime.accelerators.filter { it != Accelerator.NPU }.sorted()
        val derived = backends.associateWith { backend -> derivedBandwidth(measured, backend) }
        return artifacts.distinctBy { it.sha256 }.flatMap { artifact -> backends.map { backend ->
            val assessment = DeviceModelMatcher.assess(artifact, device, runtime, backend)
            rate(assessment, measured.lastOrNull { it.artifactSha256 == artifact.sha256 && it.backend == backend },
                derived[backend], profile, throttled, thresholds)
        } }.sortedWith(compareBy<ModelRecommendation> { it.tier.ordinal }.thenByDescending { it.tokensPerSecond ?: -1.0 }.thenBy { it.artifact.sizeBytes })
    }

    /** Best recommendation per artifact, for UIs that show one row per model. */
    fun bestPerArtifact(values: List<ModelRecommendation>): List<ModelRecommendation> = values.distinctBy { it.artifact.sha256 }

    /** Effective decode bandwidth implied by measured models on [backend]: median of tokens/s x bytes. */
    private fun derivedBandwidth(measured: List<MeasuredThroughput>, backend: Accelerator): Double? {
        val values = measured.filter { it.backend == backend }.map { it.tokensPerSecond * it.artifactSizeBytes }.sorted()
        return if (values.isEmpty()) null else values[values.size / 2]
    }

    private fun rate(assessment: ModelAssessment, measured: MeasuredThroughput?, derived: Double?, profile: DevicePerformanceProfile?,
                     throttled: Boolean, t: RecommendationThresholds): ModelRecommendation {
        val reasons = assessment.reasons.toMutableList()
        when (assessment.status) {
            FitStatus.UNSUPPORTED -> return ModelRecommendation(assessment, RecommendationTier.UNSUPPORTED, null, null, reasons)
            FitStatus.UNKNOWN -> return ModelRecommendation(assessment, RecommendationTier.UNKNOWN, null, null, reasons)
            FitStatus.NEEDS_MEMORY -> return ModelRecommendation(assessment, RecommendationTier.TOO_HEAVY, null, null, reasons)
            FitStatus.CANDIDATE -> Unit
        }
        val size = assessment.artifact.sizeBytes.toDouble()
        val (speed, evidence) = when {
            measured != null -> measured.tokensPerSecond to PerformanceEvidence.MEASURED_ON_DEVICE
            derived != null -> derived / size to PerformanceEvidence.ESTIMATED
            profile != null -> profile.memoryBandwidthBytesPerSecond * t.decodeEfficiency / size to PerformanceEvidence.ESTIMATED
            else -> return ModelRecommendation(assessment, RecommendationTier.UNKNOWN, null, null,
                reasons + "Device performance is not calibrated; run calibration or measure this model on the device")
        }
        var tier = when {
            speed >= t.smoothTokensPerSecond -> RecommendationTier.SMOOTH
            speed >= t.minimumUsableTokensPerSecond -> RecommendationTier.USABLE
            else -> RecommendationTier.TOO_HEAVY
        }
        reasons += if (evidence == PerformanceEvidence.MEASURED_ON_DEVICE) "Measured %.1f tokens/s on this device".format(speed)
            else if (derived != null) "Estimated %.1f tokens/s from another model measured on this device".format(speed)
            else "Estimated %.1f tokens/s from calibrated memory bandwidth".format(speed)
        if (tier == RecommendationTier.TOO_HEAVY) reasons += "Below the minimum usable speed of %.0f tokens/s".format(t.minimumUsableTokensPerSecond)
        if (tier == RecommendationTier.SMOOTH && evidence == PerformanceEvidence.ESTIMATED && assessment.backend == Accelerator.GPU && derived == null) {
            tier = RecommendationTier.USABLE; reasons += "GPU speed depends on the driver; measure on this device to confirm smooth"
        }
        if (tier == RecommendationTier.SMOOTH && throttled) {
            tier = RecommendationTier.USABLE; reasons += "Device is thermally throttled now; expect slower generation"
        }
        return ModelRecommendation(assessment, tier, speed, evidence, reasons)
    }
}
