package com.federis.edge.checks

import com.federis.edge.DeviceHardware
import com.federis.edge.catalog.*

private const val GB = 1L shl 30
private fun artifact(name: String, size: Long, seed: Char) = ModelArtifact("publisher/model", "a".repeat(40), name, size,
    seed.toString().repeat(64), "apache-2.0", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION))
private fun rejects(block: () -> Unit) { try { block(); error("Expected rejection") } catch (_: IllegalArgumentException) {} }

fun recommenderChecks(): Int {
    var count = 0
    fun test(name: String, operation: () -> Unit) { operation(); count++; println("PASS recommender $name") }
    val device = DeviceHardware(8, listOf("arm64-v8a"), 8 * GB, 5 * GB, 0x30000, "Test GPU", "Test chip")
    val runtime = RuntimeSupport.LITERT_TEXT
    val small = artifact("small.litertlm", 1 * GB, 'a'); val medium = artifact("medium.litertlm", 2 * GB, 'b')
    fun profile(gbPerSecond: Long) = DevicePerformanceProfile("device", gbPerSecond * GB, 1)
    fun one(list: List<ModelRecommendation>, a: ModelArtifact, backend: Accelerator) = list.single { it.artifact == a && it.backend == backend }

    test("uncalibrated device is UNKNOWN, never guessed") {
        val r = ModelRecommender.recommend(listOf(small), device, runtime, null)
        check(r.all { it.tier == RecommendationTier.UNKNOWN && it.tokensPerSecond == null && it.reasons.any { s -> "not calibrated" in s } })
    }
    test("15 tok/s boundary is SMOOTH on CPU; estimated GPU stays USABLE until measured") {
        val r = ModelRecommender.recommend(listOf(small), device, runtime, profile(15))
        one(r, small, Accelerator.CPU).let { check(it.tier == RecommendationTier.SMOOTH && it.evidence == PerformanceEvidence.ESTIMATED && it.tokensPerSecond == 15.0) }
        one(r, small, Accelerator.GPU).let { check(it.tier == RecommendationTier.USABLE && it.reasons.any { s -> "driver" in s }) }
    }
    test("USABLE and TOO_HEAVY by estimated speed") {
        check(one(ModelRecommender.recommend(listOf(medium), device, runtime, profile(8)), medium, Accelerator.CPU).tier == RecommendationTier.USABLE)
        one(ModelRecommender.recommend(listOf(medium), device, runtime, profile(4)), medium, Accelerator.CPU).let {
            check(it.tier == RecommendationTier.TOO_HEAVY && it.tokensPerSecond == 2.0 && it.reasons.any { s -> "minimum usable" in s }) }
    }
    test("measured result overrides estimate, including GPU") {
        val m = listOf(MeasuredThroughput(medium.sha256, medium.sizeBytes, Accelerator.GPU, 20.0), MeasuredThroughput(medium.sha256, medium.sizeBytes, Accelerator.CPU, 2.0))
        val r = ModelRecommender.recommend(listOf(medium), device, runtime, profile(100), m)
        one(r, medium, Accelerator.GPU).let { check(it.tier == RecommendationTier.SMOOTH && it.evidence == PerformanceEvidence.MEASURED_ON_DEVICE) }
        check(one(r, medium, Accelerator.CPU).tier == RecommendationTier.TOO_HEAVY)
    }
    test("one measured model calibrates estimates for others on the same backend") {
        // 8 tok/s on 2 GB => 16 GB/s effective; 1 GB model estimated at 16 tok/s.
        // The measured model need not be in the ranked list.
        val r = ModelRecommender.recommend(listOf(small), device, runtime, null, listOf(MeasuredThroughput(medium.sha256, medium.sizeBytes, Accelerator.CPU, 8.0)))
        one(r, small, Accelerator.CPU).let { check(it.tier == RecommendationTier.SMOOTH && it.evidence == PerformanceEvidence.ESTIMATED && it.tokensPerSecond == 16.0) }
        check(one(r, small, Accelerator.GPU).tier == RecommendationTier.UNKNOWN)
    }
    test("thermal throttling downgrades SMOOTH") {
        check(one(ModelRecommender.recommend(listOf(small), device, runtime, profile(30), throttled = true), small, Accelerator.CPU).let {
            it.tier == RecommendationTier.USABLE && it.reasons.any { s -> "throttled" in s } })
    }
    test("memory and format failures are not rescued by speed") {
        val huge = artifact("huge.litertlm", 6 * GB, 'c'); val gguf = artifact("model.gguf", GB, 'd')
        val r = ModelRecommender.recommend(listOf(huge, gguf), device, runtime, profile(1000), listOf(MeasuredThroughput(huge.sha256, huge.sizeBytes, Accelerator.CPU, 50.0)))
        check(one(r, huge, Accelerator.CPU).tier == RecommendationTier.TOO_HEAVY && one(r, gguf, Accelerator.CPU).tier == RecommendationTier.UNSUPPORTED)
        val noGles = device.copy(glesVersion = 0x20000)
        check(one(ModelRecommender.recommend(listOf(small), noGles, runtime, profile(30)), small, Accelerator.GPU).tier == RecommendationTier.UNSUPPORTED)
    }
    test("ranking puts best tier and fastest first; one row per artifact") {
        val r = ModelRecommender.recommend(listOf(medium, small), device, runtime, profile(20))
        check(r.first().artifact == small && r.first().tier == RecommendationTier.SMOOTH)
        check(r.zipWithNext().all { (a, b) -> a.tier.ordinal <= b.tier.ordinal })
        check(ModelRecommender.bestPerArtifact(r).map { it.artifact } == listOf(small, medium))
        check(ModelRecommender.recommend(emptyList(), device, runtime, profile(20)).isEmpty())
    }
    test("invalid inputs are rejected") {
        rejects { DevicePerformanceProfile("device", 0, 1) }; rejects { DevicePerformanceProfile(" ", 1, 1) }
        rejects { MeasuredThroughput("bad", 1, Accelerator.CPU, 1.0) }; rejects { MeasuredThroughput("a".repeat(64), 1, Accelerator.CPU, Double.NaN) }
        rejects { MeasuredThroughput("a".repeat(64), 0, Accelerator.CPU, 1.0) }
        rejects { RecommendationThresholds(smoothTokensPerSecond = 3.0, minimumUsableTokensPerSecond = 3.0) }
    }
    return count
}
