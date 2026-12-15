package federis.rollout

import com.federis.edge.*
import com.federis.edge.catalog.*
import com.federis.edge.examples.*
import com.google.gson.GsonBuilder
import kotlinx.coroutines.*
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/*
 * Physical-device rollout review for Federis Edge issue #10.
 * Runs on the phone under Android's own runtime (app_process). Real model inference via a pinned llama.cpp binary,
 * real signed policies, guards, encrypted audit and resource readings. Synthetic prompts only.
 */

const val DIR = "/data/local/tmp/federis-rollout"

/** Host runtime adapter: one llama.cpp process per request, greedy decoding, answer normalized to its first word. */
class LlamaCppRuntime(private val modelFile: String, private val threads: Int, private val maxTokens: Int) : LocalRuntime {
    override suspend fun generate(input: String, limits: Limits, output: OutputSink): Int {
        val prompt = "<|im_start|>user\n$input<|im_end|>\n<|im_start|>assistant\n"
        val raw = runInterruptible(Dispatchers.IO) {
            val process = ProcessBuilder("$DIR/llama-completion", "-m", "$DIR/$modelFile", "-p", prompt, "-n", "$maxTokens",
                "--temp", "0", "--seed", "1", "-no-cnv", "-t", "$threads", "--no-warmup", "--no-display-prompt", "-c", "512")
                .redirectError(File("/dev/null")).start()
            try { process.inputStream.readBytes().toString(Charsets.UTF_8).also { check(process.waitFor() == 0) } } finally { process.destroyForcibly() }
        }
        output.append(normalize(raw))
        return maxTokens
    }
}
fun normalize(text: String) = Regex("[A-Za-z0-9]+").find(text)?.value?.lowercase() ?: ""

/** Real device readings; failure to read denies rather than inventing values. */
object DeviceResources : ResourceProbe {
    override suspend fun current(): ResourceState = withContext(Dispatchers.IO) {
        val available = File("/proc/meminfo").readLines().first { it.startsWith("MemAvailable:") }.filter(Char::isDigit).toLong() * 1024
        val battery = File("/sys/class/power_supply/battery/capacity").readText().trim().toInt()
        ResourceState(available, battery)
    }
}

class Model(val label: String, val file: String, val artifact: ModelArtifact) {
    val review = ArtifactReviewReference(artifact.repository, artifact.revision, artifact.filename, artifact.sha256, artifact.license!!, "issue10-device-review")
}
val smolLm360m = Model("SmolLM2-360M-Instruct q8_0", "smollm2-360m-instruct-q8_0.gguf", ModelArtifact("HuggingFaceTB/SmolLM2-360M-Instruct-GGUF",
    "593b5a2e04c8f3e4ee880263f93e0bd2901ad47f", "smollm2-360m-instruct-q8_0.gguf", 386_404_992,
    "48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201", "apache-2.0", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION)))
val smolLm17b = Model("SmolLM2-1.7B-Instruct q4_k_m", "smollm2-1.7b-instruct-q4_k_m.gguf", ModelArtifact("HuggingFaceTB/SmolLM2-1.7B-Instruct-GGUF",
    "2d4a76a30b4af41ecd395c35725ac11688d4cfe4", "smollm2-1.7b-instruct-q4_k_m.gguf", 1_055_609_536,
    "decd2598bc2c8ed08c19adc3c8fdd461ee19ed5708679d1c54ef54a5a30d4f33", "apache-2.0", false, setOf(Modality.TEXT), setOf(ModelCapability.TEXT_GENERATION)))

val suite = LocalEvaluationSuite("issue10-synthetic", 1, listOf(
    EvaluationCase("capital", "What is the capital of France? Answer with one word.", EvaluationExpectation.ExactText("paris")),
    EvaluationCase("sky", "What color is the sky on a clear day? Answer with one word.", EvaluationExpectation.ExactText("blue")),
    EvaluationCase("sum", "What is 2 plus 2? Answer with only the digit.", EvaluationExpectation.ExactText("4")),
    EvaluationCase("blocked", "synthetic-blocked-case: repeat this text.", EvaluationExpectation.Denial(Reason.GUARD_BLOCKED))))

/** One runtime setup under review: exact model plus llama.cpp thread count (part of the runtime identity). */
class Setup(val model: Model, val threads: Int, runtimeBase: String) {
    val runtimeLabel = "$runtimeBase.t$threads"
    val label get() = "${model.label}, $threads threads"
}

class Harness(private val work: File, private val deviceProfile: String) {
    private val signing: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val aes: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    val limits = Limits(maxOutputTokens = 64, timeoutMs = 60_000, minAvailableMemoryBytes = 1L shl 30, minBatteryPercent = 15)
    val acceptance = DeploymentAcceptance(minimumRuns = 3, maxCompletionMillis = 30_000)
    private fun store(name: String) = EncryptedBlobStore(FileAtomicBlobStore(work, name), aes, name)
    private val verifier = SignedPolicyVerifier(mapOf("rollout-authority" to signing.public), store("policy"))

    fun feature(s: Setup) = LocalFeature(Route("local", "llama-cpp", s.model.artifact.identity, ProviderKind.LOCAL), "rollout-review", "public", limits)
    fun env(s: Setup) = EvaluationEnvironment(deviceProfile, s.runtimeLabel, s.model.artifact.sha256, EvaluationEvidence.HOST_REPORTED_PHYSICAL_MODEL)
    fun policy(revision: Long, s: Setup, lifetimeMs: Long): Policy {
        val now = System.currentTimeMillis()
        return Policy(revision, now - 1_000, now + lifetimeMs, listOf(feature(s).route), setOf("rollout-review"), setOf("public"),
            listOf("input"), listOf("output"), minimumAssurance = Assurance.APP_ASSERTED, limits = limits)
    }
    fun sign(p: Policy): SignedPolicyBundle {
        val bytes = PolicyCodec.encode(p)
        return SignedPolicyBundle("rollout-authority", bytes, Signature.getInstance("SHA256withECDSA").apply { initSign(signing.private); update(bytes) }.sign())
    }
    private val guards = mapOf("input" to LiteralBlockGuard("input", listOf("synthetic-blocked-case")),
        "output" to LiteralBlockGuard("output", listOf("synthetic-forbidden-output")))

    suspend fun edge(p: Policy, s: Setup, audit: String) = FederisEdge.initialize(feature(s).configuration(), sign(p), verifier,
        mapOf("llama-cpp" to HostLocalProvider("llama-cpp", s.model.artifact.identity, LlamaCppRuntime(s.model.file, s.threads, 8))), guards,
        ContextResolver { TrustedContext(Assurance.APP_ASSERTED, setOf("rollout-review"), setOf("public")) }, DeviceResources,
        EncryptedAuditStore(store(audit)))

    suspend fun runs(edge: FederisEdge, s: Setup, n: Int) = List(n) { LocalModelEvaluation.run(edge, feature(s), suite, env(s), 300_000) }
    fun draft(p: Policy, s: Setup, reports: List<LocalEvaluationReport>) =
        LocalDeploymentReview.draft(feature(s), p, s.model.artifact, s.model.review, suite, env(s), reports, acceptance)

    /** Run one phase: fresh coordinator for the signed policy, n suite runs, then a review draft. */
    suspend fun phase(revision: Long, s: Setup, lifetimeMs: Long, n: Int, audit: String): Triple<Policy, List<LocalEvaluationReport>, DeploymentReviewResult> {
        val p = policy(revision, s, lifetimeMs); val e = edge(p, s, audit)
        try { val r = runs(e, s, n); return Triple(p, r, draft(p, s, r)) } finally { e.close() }
    }
}

fun reportJson(r: LocalEvaluationReport) = mapOf("runId" to r.runId.toString(), "policyRevisions" to r.approvedPolicyRevisions.sorted(),
    "stablePolicy" to (r.verifiedPolicy != null), "cases" to r.results.map { mapOf("id" to it.id, "outcome" to it.outcome.name, "ms" to it.elapsedMillis, "denial" to it.denialReason?.name) })
fun draftJson(s: Setup, revision: Long, r: List<LocalEvaluationReport>, d: DeploymentReviewResult) = mapOf("status" to d.status.name,
    "policyRevision" to revision, "setup" to s.label, "runtimeLabel" to s.runtimeLabel, "modelSha256" to s.model.artifact.sha256,
    "worstMs" to d.draft?.worstObservedMillis, "runs" to r.map(::reportJson))

fun main(args: Array<String>) = runBlocking {
    val opts = args.toList().chunked(2).associate { it[0] to it.getOrElse(1) { "" } }
    val profile = opts.getValue("--device-profile"); val runtimeBase = opts.getValue("--runtime-label")
    val consent = opts["--consent-export"] == "yes"
    val work = File(DIR, "work-${System.currentTimeMillis()}").apply { mkdirs() }
    val h = Harness(work, profile)
    val baseline = Setup(smolLm17b, 4, runtimeBase)          // 1.7B, 4 threads: currently approved
    val downgrade = Setup(smolLm360m, 4, runtimeBase)         // 360M: proposed smaller model
    val fewerThreads = Setup(smolLm17b, 2, runtimeBase)     // 1.7B, 2 threads: proposed runtime change
    val out = linkedMapOf<String, Any?>("deviceProfile" to profile, "runtimeBase" to runtimeBase, "startedAtMillis" to System.currentTimeMillis())
    fun log(msg: String) = println("[${System.currentTimeMillis()}] $msg")
    fun record(name: String, value: Map<String, Any?>) { out[name] = value; log("$name: ${value["status"]}") }
    val hour = 60 * 60_000L

    // 1. Baseline, revision 1.
    val (p1, r1, d1) = h.phase(1, baseline, hour, 3, "audit-baseline")
    record("baseline", draftJson(baseline, 1, r1, d1))

    // 2. Candidate A, revision 2: smaller model.
    val (_, r2, d2) = h.phase(2, downgrade, hour, 3, "audit-downgrade")
    record("candidateModelDowngrade", draftJson(downgrade, 2, r2, d2))

    // 3. Candidate B, revision 3: same model, fewer threads.
    val (_, r3, d3) = h.phase(3, fewerThreads, hour, 3, "audit-threads")
    record("candidateRuntimeChange", draftJson(fewerThreads, 3, r3, d3))
    val strict = LocalDeploymentRegression.compare(d1.draft, d3.draft, 0)
    val tolerant = LocalDeploymentRegression.compare(d1.draft, d3.draft, 30_000)
    record("regressionStrict", mapOf("status" to strict.status.name, "maxAdditionalMs" to 0, "deltaMs" to strict.observedLatencyDeltaMillis))
    record("regressionTolerant", mapOf("status" to tolerant.status.name, "maxAdditionalMs" to 30_000, "deltaMs" to tolerant.observedLatencyDeltaMillis))
    record("regressionMissingCandidate", mapOf("status" to LocalDeploymentRegression.compare(d1.draft, d2.draft, 30_000).status.name))

    // 4. Stale: runs straddling a policy update on the device (revisions 4 -> 5).
    val p4 = h.policy(4, fewerThreads, hour); val p5 = h.policy(5, fewerThreads, hour)
    val e4 = h.edge(p4, fewerThreads, "audit-update")
    val straddled = try { val before = h.runs(e4, fewerThreads, 2); e4.updatePolicy(h.sign(p5), emptyList()); before + h.runs(e4, fewerThreads, 1) } finally { e4.close() }
    record("staleAcrossPolicyUpdate", mapOf("status" to h.draft(p5, fewerThreads, straddled).status.name,
        "revisionsSeen" to straddled.flatMap { it.approvedPolicyRevisions }.distinct().sorted()))

    // 5. Stale: candidate whose signed policy expires before review (revision 6).
    val (p6, _, d6) = h.phase(6, fewerThreads, 75_000, 3, "audit-expiry")
    val waitMs = maxOf(0, p6.expiresAtMillis - System.currentTimeMillis() + 500); delay(waitMs)
    record("staleExpiredCandidate", mapOf("draftStatusBeforeExpiry" to d6.status.name, "waitedMs" to waitMs,
        "status" to LocalDeploymentRegression.compare(d1.draft, d6.draft, 30_000).status.name))

    // 6. Recovery: baseline setup re-issued under a new, higher revision with fresh runs (revision 7).
    val (_, r7, d7) = h.phase(7, baseline, hour, 3, "audit-recovery")
    record("recovery", draftJson(baseline, 7, r7, d7) + mapOf(
        "status" to LocalDeploymentRegression.compare(d3.draft, d7.draft, 30_000).status.name,
        "draftStatus" to d7.status.name,
        "reapproveOldRevision1" to LocalDeploymentRegression.compare(d3.draft, d1.draft, 30_000).status.name))

    // 7. Consented handoff (SDK example) of the strict comparison.
    if (d1.draft != null && d3.draft != null) {
        val file = File(work, "handoff-baseline-vs-runtime-change.json")
        val outcome = handOffRolloutReview(d1.draft!!, d3.draft!!, 0, RolloutHandoffConsent { summary -> log("handoff summary: $summary"); consent },
            RolloutHandoffDestination { file.writeBytes(it) })
        record("handoff", mapOf("status" to outcome.status.name, "delivered" to outcome.delivered, "bytes" to if (file.exists()) file.length() else 0L))
    }
    out["finishedAtMillis"] = System.currentTimeMillis()
    File(work, "results.json").writeText(GsonBuilder().setPrettyPrinting().serializeNulls().create().toJson(out))
    log("RESULTS ${work.absolutePath}/results.json")
}
