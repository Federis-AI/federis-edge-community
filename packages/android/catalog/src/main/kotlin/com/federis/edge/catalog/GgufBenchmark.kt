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
object GgufBenchmark {
    private val prompts=listOf("What is 2 plus 2? Answer briefly.","List the first five positive integers.","Describe a triangle in one short sentence.")
    /** Sequential public synthetic workload only; no retries or raw content retention. */
    suspend fun run(artifact:ModelArtifact,repeats:Int=1,clockNanos:()->Long=System::nanoTime,
                    invoke:suspend (String)->GgufBenchmarkOutcome):GgufBenchmarkReport {
        require(artifact in LlamaDevelopmentApproval.reviewedArtifacts && repeats in 1..3)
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
