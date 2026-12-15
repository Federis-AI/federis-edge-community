package com.federis.edge.ai.checks

import com.federis.edge.*
import com.federis.edge.ai.*
import kotlinx.coroutines.*
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator

internal class Fixture {
    val dir = Files.createTempDirectory("edge-ai-checks").toFile()
    val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val aes = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    fun auditStorage() = EncryptedBlobStore(FileAtomicBlobStore(dir, "audit"), aes, "audit")
    val persistentAudit = EncryptedAuditStore(auditStorage())
    val events = mutableListOf<AuditEvent>()
    var failedStage: String? = null
    val audit = object : AuditStore {
        override suspend fun append(event: AuditEvent) { if (event.stage == failedStage) error("private failure"); persistentAudit.append(event); events += event }
        override suspend fun export(consent: Boolean) = persistentAudit.export(consent)
        override suspend fun close() = persistentAudit.close()
    }
    var modelCalls = 0
    var toolCalls = 0
    var output: suspend (Int, String) -> String = { _, _ -> "hello" }
    val inputs = mutableListOf<String>()
    val req = Request("", "demo", "public")
    suspend fun edge(block: String = "BLOCKED"): FederisEdge {
        val now = System.currentTimeMillis()
        val p = Policy(1, now-1000, now+300_000,
            listOf(Route("local", "model", "test-model", ProviderKind.LOCAL)), setOf("demo"), setOf("public", "private"),
            listOf("guard"), listOf("guard"), limits = Limits(maxInputBytes = 64_000, maxOutputBytes = 8192))
        val data = PolicyCodec.encode(p)
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(key.private); update(data) }.sign()
        val storage = EncryptedBlobStore(FileAtomicBlobStore(dir, "policy"), aes, "policy")
        return FederisEdge.initialize(EdgeConfig("local", setOf("local"), setOf("demo"), setOf("public", "private"), limits = p.limits),
            SignedPolicyBundle("key", data, sig), SignedPolicyVerifier(mapOf("key" to key.public), storage),
            mapOf("model" to HostLocalProvider("model", "test-model", LocalRuntime { input, _, sink ->
                modelCalls++; inputs += input; sink.append(output(modelCalls, input)); 1
            })), mapOf("guard" to LiteralBlockGuard("guard", listOf(block))),
            ContextResolver { TrustedContext(Assurance.PLATFORM_VERIFIED, setOf("demo"), setOf("public", "private")) },
            ResourceProbe { ResourceState(8L shl 30, 100) }, audit)
    }
    fun tool() = Tool("lookup", "Read a local inventory item", ObjectSchema(mapOf("item" to ValueType.STRING)), ToolHandler {
        check(!Thread.currentThread().name.startsWith("main")); toolCalls++; "in stock"
    })
}
private val allow = ToolAuthorizer { _, _ -> true }
private val call = """{"id":"call1","tool":"lookup","arguments":{"item":"tea"}}"""
private suspend fun denied(reason: AIReason, action: suspend () -> Unit) {
    try { action(); error("Expected denial $reason") } catch (e: AIException) { check(e.reason == reason) { "${e.reason} != $reason" } }
}
fun main() = runBlocking {
    var count = 0
    suspend fun test(name: String, action: suspend (Fixture, FederisEdge, EdgeAI) -> Unit) {
        val f = Fixture(); val edge = f.edge()
        try { action(f, edge, EdgeAI(edge, f.req)); count++; println("PASS assistant $name") }
        finally { edge.close(); f.dir.deleteRecursively() }
    }
    test("simple generate uses governed provider") { f, _, ai ->
        check(ai.generate("hello").text == "hello" && f.modelCalls == 1)
    }
    test("blocked input never reaches model") { f, _, ai ->
        denied(AIReason.MODEL_DENIED) { ai.generate("BLOCKED") }; check(f.modelCalls == 0)
    }
    test("structured JSON validates declared primitive types") { f, _, ai ->
        f.output = { _, _ -> """{"name":"tea","quantity":2,"available":true}""" }
        val schema = ObjectSchema(mapOf("name" to ValueType.STRING, "quantity" to ValueType.NUMBER, "available" to ValueType.BOOLEAN))
        check(ai.generateStructured("stock", schema).values["name"] == ToolValue.Text("tea"))
    }
    for (bad in listOf("""{"name":1}""", """{"name":"tea","extra":"x"}""", """{"name":"tea","name":"coffee"}""", """{"name":[1]}""", """{"name":"tea"} trailing""")) {
        test("invalid structured object rejects $bad") { f, _, ai ->
            f.output = { _, _ -> bad }
            denied(AIReason.MODEL_DENIED) { ai.generateStructured("stock", ObjectSchema(mapOf("name" to ValueType.STRING))) }
        }
    }
    test("tool loop executes typed callback off UI and includes result in next governed turn") { f, _, ai ->
        f.output = { turn, _ -> if (turn == 1) call else """{"final":"Tea is in stock"}""" }
        check(ai.chat("stock?", listOf(f.tool()), allow, f.audit).text == "Tea is in stock")
        check(f.toolCalls == 1 && f.modelCalls == 2 && f.inputs.last().contains("in stock"))
        check(f.events.any { it.stage == "tool-preflight" } && f.events.any { it.stage == "tool-terminal" })
        check(f.events.none { it.toString().contains("tea") || it.toString().contains("in stock") })
    }
    test("host denial prevents tool side effect") { f, _, ai ->
        f.output = { _, _ -> call }
        denied(AIReason.TOOL_DENIED) { ai.chat("stock", listOf(f.tool()), ToolAuthorizer { _, _ -> false }, f.audit) }
        check(f.toolCalls == 0)
    }
    test("unknown tool never executes") { f, _, ai ->
        f.output = { _, _ -> call.replace("lookup", "delete") }
        denied(AIReason.TOOL_DENIED) { ai.chat("stock", listOf(f.tool()), allow, f.audit) }; check(f.toolCalls == 0)
    }
    test("invalid arguments never reach authorization or callback") { f, _, ai ->
        f.output = { _, _ -> call.replace("\"tea\"", "42") }
        denied(AIReason.INVALID_RESPONSE) { ai.chat("stock", listOf(f.tool()), ToolAuthorizer { _, _ -> error("must not authorize") }, f.audit) }
        check(f.toolCalls == 0)
    }
    test("tool preflight audit failure prevents action") { f, _, ai ->
        f.output = { _, _ -> call }; f.failedStage = "tool-preflight"
        denied(AIReason.AUDIT_FAILED) { ai.chat("stock", listOf(f.tool()), allow, f.audit) }; check(f.toolCalls == 0)
    }
    test("model terminal audit failure prevents action") { f, _, ai ->
        f.output = { _, _ -> call }; f.failedStage = "terminal"
        denied(AIReason.MODEL_DENIED) { ai.chat("stock", listOf(f.tool()), allow, f.audit) }; check(f.toolCalls == 0)
    }
    test("decoded escaped final answer gets guards") { f, _, ai ->
        f.output = { _, _ -> """{"final":"\u0042LOCKED"}""" }
        denied(AIReason.MODEL_DENIED) { ai.chat("stock", emptyList(), allow, f.audit) }
    }
    test("tool results are input guarded before next provider") { f, _, ai ->
        f.output = { _, _ -> call }
        val tool = Tool("lookup", "Local read", ObjectSchema(mapOf("item" to ValueType.STRING)), ToolHandler { f.toolCalls++; "BLOCKED" })
        denied(AIReason.MODEL_DENIED) { ai.chat("stock", listOf(tool), allow, f.audit) }
        check(f.modelCalls == 1 && f.toolCalls == 1)
    }
    test("duplicate call ID never retries an action") { f, _, ai ->
        f.output = { _, _ -> call }
        denied(AIReason.INVALID_RESPONSE) { ai.chat("stock", listOf(f.tool()), allow, f.audit) }; check(f.toolCalls == 1)
    }
    test("zero tool budget prevents action") { f, _, ai ->
        f.output = { _, _ -> call }
        denied(AIReason.LIMIT_EXCEEDED) { ai.chat("stock", listOf(f.tool()), allow, f.audit, ChatOptions(maxToolCalls = 0)) }; check(f.toolCalls == 0)
    }
    test("cooperative tool deadline cancels without retry") { f, _, ai ->
        f.output = { _, _ -> call }
        var cancelled = false
        val tool = Tool("lookup", "Local read", ObjectSchema(mapOf("item" to ValueType.STRING)), ToolHandler {
            f.toolCalls++
            try { awaitCancellation() } finally { cancelled = true }
        })
        // Give signed-policy evaluation and encrypted storage time on busy CI hosts,
        // while the deliberately non-completing tool must still be cancelled by the deadline.
        try { ai.chat("stock", listOf(tool), allow, f.audit, ChatOptions(timeoutMs = 2_000)); error("expected timeout") }
        catch (_: TimeoutCancellationException) {
            check(cancelled && f.toolCalls == 1 && f.modelCalls == 1)
            check(f.events.any { it.stage == "tool-terminal" && it.reason == "CANCELLED" })
        }
    }
    test("oversized tool result records failure and never reaches another provider") { f, _, ai ->
        f.output = { _, _ -> call }
        val tool = Tool("lookup", "Local read", ObjectSchema(mapOf("item" to ValueType.STRING)), ToolHandler { "x".repeat(5000) })
        denied(AIReason.LIMIT_EXCEEDED) { ai.chat("stock", listOf(tool), allow, f.audit) }
        check(f.modelCalls == 1 && f.events.any { it.stage == "tool-terminal" && it.reason == "FAILED" })
    }
    test("tool completion audit failure suppresses final model turn") { f, _, ai ->
        f.output = { _, _ -> call }; f.failedStage = "tool-terminal"
        denied(AIReason.AUDIT_FAILED) { ai.chat("stock", listOf(f.tool()), allow, f.audit) }
        check(f.modelCalls == 1 && f.toolCalls == 1)
    }
    test("simultaneous chat fails busy without second action") { f, _, ai ->
        f.output = { _, _ -> call }
        val started = CompletableDeferred<Unit>()
        val tool = Tool("lookup", "Local read", ObjectSchema(mapOf("item" to ValueType.STRING)), ToolHandler {
            started.complete(Unit); awaitCancellation()
        })
        coroutineScope {
            val job = launch { ai.chat("stock", listOf(tool), allow, f.audit) }
            started.await()
            denied(AIReason.BUSY) { ai.chat("stock", listOf(f.tool()), allow, f.audit) }
            job.cancelAndJoin()
        }
        check(f.modelCalls == 1 && f.events.any { it.stage == "tool-terminal" && it.reason == "CANCELLED" })
    }
    test("tool audit stages persist encrypted and survive reopening") { f, _, ai ->
        f.output = { turn, _ -> if (turn == 1) call else """{"final":"done"}""" }
        ai.chat("stock", listOf(f.tool()), allow, f.audit)
        val reopened = EncryptedAuditStore(f.auditStorage())
        try {
            val events = reopened.export(true)
            check(events.any { it.stage == "tool-preflight" } && events.any { it.stage == "tool-terminal" })
            check(events.none { it.toString().contains("tea") })
        } finally { reopened.close() }
    }
    test("remembered chat consent, encryption, governed recall and clear") { f, edge, publicAi ->
        fun open() = ConversationMemory(EncryptedBlobStore(FileAtomicBlobStore(f.dir,"memory"),f.aes,"memory"))
        val ai = EdgeAI(edge,f.req.copy(classification="private"))
        val memory = open()
        f.output = { _, _ -> """{"final":"Marigold"}""" }
        check(runCatching { ai.chatRemembered("seed",memory,false,emptyList(),allow,f.audit) }.isFailure)
        check(runCatching { publicAi.chatRemembered("seed",memory,true,emptyList(),allow,f.audit) }.isFailure)
        check(f.modelCalls==0 && memory.count(true)==0)
        ai.chatRemembered("project Marigold",memory,true,emptyList(),allow,f.audit)
        check(open().count(true)==1 && !f.dir.resolve("memory").readBytes().toString(Charsets.UTF_8).contains("Marigold"))
        ai.chatRemembered("recall project",open(),true,emptyList(),allow,f.audit)
        check(f.inputs.last().contains("Marigold") && open().count(true)==2)
        denied(AIReason.MODEL_DENIED) { ai.chatRemembered("BLOCKED",open(),true,emptyList(),allow,f.audit) }
        check(f.modelCalls==2 && open().count(true)==2)
        f.output = { _, _ -> """{"final":"BLOCKED"}""" }
        denied(AIReason.MODEL_DENIED) { ai.chatRemembered("deny answer",open(),true,emptyList(),allow,f.audit) }
        check(open().count(true)==2 && f.events.none { it.toString().contains("Marigold") })
        open().clear(); check(open().count(true)==0)
    }
    test("memory concurrent clear rejects stale result") { f, edge, _ ->
        fun open() = ConversationMemory(EncryptedBlobStore(FileAtomicBlobStore(f.dir,"memory"),f.aes,"memory"))
        val ai = EdgeAI(edge,f.req.copy(classification="private"))
        val started=CompletableDeferred<Unit>(); val resume=CompletableDeferred<Unit>()
        f.output={ _, _ -> started.complete(Unit); resume.await(); """{"final":"done"}""" }
        coroutineScope {
            val pending=async { runCatching { ai.chatRemembered("hello",open(),true,emptyList(),allow,f.audit) } }
            started.await(); open().clear(); resume.complete(Unit)
            check(pending.await().isFailure && open().count(true)==0)
        }
    }
    hostChecks().forEach { (name, action) -> test(name, action) }
    println("PASS: $count assistant checks")
}
