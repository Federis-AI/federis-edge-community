package com.federis.edge.catalog

import com.federis.edge.Completion
import com.federis.edge.Reason
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.math.ceil

/** Host-reported receipt from a completed, single governed request. Never store prompt/output. */
data class GgufBenchmarkOutcome(val completion:Completion,val generatedTokens:Int?)
data class GgufBenchmarkSample(val elapsedMs:Long,val generatedTokens:Int?,val denial:Reason?)
data class GgufBenchmarkReport(val modelId:String,val samples:List<GgufBenchmarkSample>) {
    val approvedCount:Int get()=samples.count{it.denial==null && it.generatedTokens!=null}
    private val approved get()=samples.filter{it.denial==null && it.generatedTokens!=null}
    val medianMs:Long? get()=approved.map{it.elapsedMs}.sorted().let{if(it.isEmpty())null else it[(it.size-1)/2]}
    val p95Ms:Long? get()=approved.map{it.elapsedMs}.sorted().let{if(it.isEmpty())null else it[ceil(it.size*0.95).toInt()-1]}
    /** End-to-end wall rate includes governance, prefill, decode and audit. Not decoder throughput. */
    val wallTokensPerSecond:Double? get()=approved.sumOf{it.elapsedMs}.takeIf{it>0}?.let{approved.sumOf{it.generatedTokens!!}*1000.0/it}
}
data class GgufMatrixResult(
    val deviceId: String,
    val modelId: String,
    val modelRevision: String,
    val modelLicense: String,
    val architecture: String,
    val quantization: String,
    val runtimeId: String,
    val runtimeRevision: String,
    val runtimeLicenses: Set<String>,
    val report: GgufBenchmarkReport?,
    val failureReason: String?
)

object GgufBenchmark {
    private val prompts=listOf("What is 2 plus 2? Answer briefly.","List the first five positive integers.","Describe a triangle in one short sentence.")
    /** Sequential public synthetic workload only; no retries or raw content retention. */
    suspend fun run(artifact:ModelArtifact,repeats:Int=1,clockNanos:()->Long=System::nanoTime,
                    invoke:suspend (String)->GgufBenchmarkOutcome):GgufBenchmarkReport {
        require(artifact in LlamaDevelopmentApproval.reviewedArtifacts && repeats in 1..3)
        return runUnchecked(artifact, repeats, clockNanos, invoke)
    }

    /** Evaluates pinned matrix entries and reports performance or failures by device, model, and runtime. */
    suspend fun runMatrix(
        deviceId: String,
        entries: List<GgufMatrixEntry> = GgufCompatibilityCatalog.pinnedEntries,
        repeats: Int = 1,
        clockNanos: () -> Long = System::nanoTime,
        invoke: suspend (GgufMatrixEntry, String) -> GgufBenchmarkOutcome
    ): List<GgufMatrixResult> {
        require(deviceId.isNotBlank() && entries.isNotEmpty() && repeats in 1..5)
        return entries.map { entry ->
            try {
                val report = runUnchecked(entry.artifact, repeats, clockNanos) { prompt -> invoke(entry, prompt) }
                GgufMatrixResult(
                    deviceId = deviceId,
                    modelId = entry.artifact.identity,
                    modelRevision = entry.artifact.revision,
                    modelLicense = entry.artifact.license.orEmpty(),
                    architecture = entry.architecture,
                    quantization = entry.quantization,
                    runtimeId = entry.runtimeId,
                    runtimeRevision = entry.runtimeRevision,
                    runtimeLicenses = entry.runtimeLicenses,
                    report = report,
                    failureReason = null
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                GgufMatrixResult(
                    deviceId = deviceId,
                    modelId = entry.artifact.identity,
                    modelRevision = entry.artifact.revision,
                    modelLicense = entry.artifact.license.orEmpty(),
                    architecture = entry.architecture,
                    quantization = entry.quantization,
                    runtimeId = entry.runtimeId,
                    runtimeRevision = entry.runtimeRevision,
                    runtimeLicenses = entry.runtimeLicenses,
                    report = null,
                    failureReason = e.message ?: e::class.simpleName ?: "failure"
                )
            }
        }
    }

    private suspend fun runUnchecked(
        artifact: ModelArtifact,
        repeats: Int,
        clockNanos: () -> Long,
        invoke: suspend (String) -> GgufBenchmarkOutcome
    ): GgufBenchmarkReport {
        val samples=mutableListOf<GgufBenchmarkSample>()
        repeat(repeats){for(prompt in prompts){
            currentCoroutineContext().ensureActive(); val start=clockNanos();val result=invoke(prompt);val duration=clockNanos()-start
            require(duration>=0);currentCoroutineContext().ensureActive()
            when(val completion=result.completion){
                is Completion.Approved -> {
                    require(completion.modelId==artifact.identity && completion.providerId==artifact.identity && result.generatedTokens?.let{it in 1..128}==true)
                    samples+=GgufBenchmarkSample(duration/1_000_000,result.generatedTokens,null)
                }
                is Completion.Denied -> { require(result.generatedTokens==null); samples+=GgufBenchmarkSample(duration/1_000_000,null,completion.reason) }
            }
        }}
        return GgufBenchmarkReport(artifact.identity,java.util.Collections.unmodifiableList(samples.toList()))
    }
}
