package com.federis.edge.checks

import com.federis.edge.*
import com.federis.edge.rag.*
import kotlinx.coroutines.*
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator

private class RagFixture {
    val directory = Files.createTempDirectory("federis-rag-").toFile()
    val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val storageKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    var embeddingCalls = 0
    var answerCalls = 0
    var accessAllowed = true
    var identityAllowed = true
    var blockComposedPrompt = false
    var invalidVector = false
    var delayEmbedding = false
    var failAuditStage: String? = null
    var failAnswerAuditOnly = false
    var revokeOnAnswer = false
    var onAnswer: (suspend () -> Unit)? = null
    var answerText = "The local source says apples."
    var seenPrompt = ""
    val auditEvents = mutableListOf<AuditEvent>()
    val feature = LocalRagFeature(Route("embed", "embedding", "host-embedding-v1", ProviderKind.LOCAL),
        Route("answer", "slm", "host-slm-v1", ProviderKind.LOCAL), 2, "rag", "private")
    val providers = feature.providers(LocalEmbeddingRuntime { text, _ ->
        embeddingCalls++
        if (delayEmbedding) delay(10_000)
        if (invalidVector) floatArrayOf(Float.NaN, 0f) else if (text.contains("apples")) floatArrayOf(1f, 0f) else floatArrayOf(0f, 1f)
    }, LocalRuntime { text, _, sink ->
        answerCalls++; seenPrompt = text; onAnswer?.invoke(); sink.append(answerText); if (revokeOnAnswer) accessAllowed = false; 8
    })
    val embedding = providers.getValue("embedding") as LocalEmbeddingProvider
    val answer = providers.getValue("slm")
    lateinit var edge: FederisEdge
    suspend fun start(): RagFixture {
        val now = System.currentTimeMillis()
        val policy = Policy(1, now - 1000, now + 60_000,
            listOf(Route("embed", "embedding", "host-embedding-v1", ProviderKind.LOCAL), Route("answer", "slm", "host-slm-v1", ProviderKind.LOCAL)),
            setOf("rag"), setOf("private"), listOf("input"), listOf("output"), limits = Limits(timeoutMs = 1000))
        val bundle = PolicyAuthoring.signPolicy(policy, "authority", PolicyPayloadSigner { payload -> java.security.Signature.getInstance("SHA256withECDSA").apply { initSign(key.private); update(payload) }.sign() })
        val verifier = SignedPolicyVerifier(mapOf("authority" to key.public), EncryptedBlobStore(FileAtomicBlobStore(directory, "policy"), storageKey, "rag-check-policy"))
        val audit = object : AuditStore {
            override suspend fun append(event: AuditEvent) { if (event.stage == failAuditStage && (!failAnswerAuditOnly || event.providerId == "slm")) error("storage unavailable"); auditEvents += event }
            override suspend fun export(consent: Boolean): List<AuditEvent> { check(consent); return auditEvents.toList() }
            override suspend fun close() = Unit
        }
        edge = FederisEdge.initialize(feature.configuration(), bundle, verifier, providers,
            mapOf("input" to object : Guardrail {
                override val id = "input"
                override suspend fun inspect(text: String, context: TrustedContext) =
                    if (text.contains("blocked-secret") || (blockComposedPrompt && text.contains("Passages:"))) GuardDecision.Block else GuardDecision.Permit
            }, "output" to LiteralBlockGuard("output", listOf("forbidden-answer"))),
            ContextResolver { TrustedContext(if (identityAllowed) Assurance.PLATFORM_VERIFIED else Assurance.APP_ASSERTED, setOf("rag"), setOf("private")) },
            ResourceProbe { ResourceState(Long.MAX_VALUE, 100) }, audit)
        return this
    }
    fun rag(limits: RagLimits = RagLimits(), store: RagIndexStore? = null) = LocalRag(edge, "embed", embedding.descriptor, 2, "answer", answer.descriptor, "rag", "private",
        DocumentAccess { _, _ -> accessAllowed }, limits, store)
    suspend fun close() { edge.close(); directory.deleteRecursively() }
}
private suspend fun expectRag(reason: RagReason, action: suspend () -> Unit) {
    try { action(); error("Expected $reason") } catch (e: RagException) { check(e.reason == reason) { "Expected $reason got ${e.reason}" } }
}
suspend fun ragChecks(): Int {
    var passed = 0
    suspend fun test(name: String, action: suspend (RagFixture) -> Unit) {
        val fixture = RagFixture().start()
        try { action(fixture); passed++; println("PASS RAG: $name") } finally { fixture.close() }
    }
    test("local retrieval selects relevant passage and sources") { f ->
        val rag = f.rag(); rag.index(LocalDocument("fruit", "apples are grown locally", "private")); rag.index(LocalDocument("other", "oranges grow elsewhere", "private"))
        val answer = rag.answer("apples?")
        check(answer.completion is Completion.Approved && answer.sources.first().documentId == "fruit")
        check(f.seenPrompt.contains("[fruit:0]") && f.embeddingCalls == 3 && f.answerCalls == 1)
    }
    test("semantic rank-only search omits content, uses governed embedding and denies blocked or unauthorized queries") { f ->
        val rag=f.rag(); check(rag.search("apples").isEmpty() && f.embeddingCalls==0)
        rag.index(LocalDocument("fruit","apples are grown locally","private")); rag.index(LocalDocument("other","oranges grow elsewhere","private"))
        check(rag.search("apples").first().documentId=="fruit" && f.embeddingCalls==3 && f.answerCalls==0)
        expectRag(RagReason.GOVERNANCE_DENIED) { rag.search("blocked-secret") }
        f.accessAllowed=false; expectRag(RagReason.ACCESS_DENIED) { rag.search("apples") }; check(f.embeddingCalls==3)
    }
    test("compiled private document feature uses both signed local routes with authorized sources") { f ->
        check(f.feature.configuration().offline && f.feature.configuration().allowedRoutes == setOf("embed", "answer"))
        val answer = com.federis.edge.examples.askPrivateDocument(f.feature, f.edge, DocumentAccess { id, _ -> id == "manual" },
            "manual", "apples are stored in bin A", "where are the apples?")
        check(answer.completion is Completion.Approved && answer.sources.single().documentId == "manual")
        check(f.embeddingCalls == 2 && f.answerCalls == 1)
        check(f.auditEvents.filter { it.stage == "preflight" }.map { it.providerId } == listOf("embedding", "embedding", "slm"))
    }
    test("private document recipe fails before embedding without access") { f ->
        expectRag(RagReason.ACCESS_DENIED) { com.federis.edge.examples.askPrivateDocument(f.feature, f.edge, DocumentAccess { _, _ -> false },
            "manual", "private text", "question") }
        check(f.embeddingCalls == 0 && f.answerCalls == 0)
    }
    test("document feature rejects aliased routes/providers or cloud") { f ->
        for ((embed, answer) in listOf(f.feature.embeddingRoute to f.feature.embeddingRoute,
            f.feature.embeddingRoute to f.feature.answerRoute.copy(providerId = f.feature.embeddingRoute.providerId),
            f.feature.embeddingRoute to Route("remote", "broker", "model", ProviderKind.CLOUD, "https://example.com"))) {
            try { LocalRagFeature(embed, answer, 2, "rag", "private"); error("invalid setup accepted") }
            catch (e: EdgeException) { check(e.reason == Reason.CONFIG_INVALID) }
        }
    }
    test("input denial reaches neither embedding nor SLM") { f ->
        val rag = f.rag(); expectRag(RagReason.GOVERNANCE_DENIED) { rag.index(LocalDocument("d", "blocked-secret", "private")) }
        check(f.embeddingCalls == 0 && f.answerCalls == 0 && rag.indexStats().documents == 0)
    }
    test("blocked query stops retrieval and generation") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples", "private")); expectRag(RagReason.GOVERNANCE_DENIED) { rag.answer("blocked-secret") }
        check(f.embeddingCalls == 1 && f.answerCalls == 0)
    }
    test("output denial returns no answer or sources") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples", "private")); f.answerText = "forbidden-answer"
        val answer = rag.answer("apples"); check(answer.completion is Completion.Denied && answer.sources.isEmpty())
    }
    test("classification mismatch cannot relabel documents") { f ->
        expectRag(RagReason.ACCESS_DENIED) { f.rag().index(LocalDocument("d", "apples", "public")) }; check(f.embeddingCalls == 0)
    }
    test("unauthorized document access prevents model use") { f ->
        f.accessAllowed = false; expectRag(RagReason.ACCESS_DENIED) { f.rag().index(LocalDocument("d", "apples", "private")) }; check(f.embeddingCalls == 0)
    }
    test("revoked document read prevents SLM use") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples", "private")); f.accessAllowed = false
        expectRag(RagReason.ACCESS_DENIED) { rag.answer("apples") }; check(f.answerCalls == 0 && f.embeddingCalls == 1)
    }
    test("revoked identity fails closed") { f ->
        f.identityAllowed = false; expectRag(RagReason.GOVERNANCE_DENIED) { f.rag().index(LocalDocument("d", "apples", "private")) }; check(f.embeddingCalls == 0)
    }
    test("invalid vector rejected without publishing index") { f ->
        f.invalidVector = true; val rag = f.rag(); expectRag(RagReason.GOVERNANCE_DENIED) { rag.index(LocalDocument("d", "apples", "private")) }; check(rag.indexStats().chunks == 0)
    }
    test("failed replacement preserves prior document") { f ->
        val rag = f.rag(); val before = rag.index(LocalDocument("d", "apples", "private"))
        expectRag(RagReason.GOVERNANCE_DENIED) { rag.index(LocalDocument("d", "blocked-secret", "private")) }
        check(rag.indexStats() == before && rag.answer("apples").completion is Completion.Approved)
    }
    test("bounded index denies before embedding") { f ->
        val rag = f.rag(RagLimits(maxIndexBytes = 1024)); expectRag(RagReason.RESOURCE_LIMIT) { rag.index(LocalDocument("d", "x".repeat(1200), "private")) }; check(f.embeddingCalls == 0)
    }
    test("unicode chunk boundaries preserve surrogate pairs") { f ->
        val rag = f.rag(RagLimits(chunkCodePoints = 16, overlapCodePoints = 3)); val stats = rag.index(LocalDocument("d", "😀".repeat(35), "private")); check(stats.chunks == 3)
        expectRag(RagReason.INVALID_DOCUMENT) { rag.index(LocalDocument("bad", "\uD800", "private")) }
    }
    test("no matching context does not call SLM") { f ->
        val rag = f.rag(RagLimits(minimumSimilarity = 0.5)); rag.index(LocalDocument("d", "oranges", "private")); expectRag(RagReason.NO_CONTEXT) { rag.answer("apples") }; check(f.answerCalls == 0)
    }
    test("preflight audit failure prevents embedding") { f ->
        f.failAuditStage = "preflight"; expectRag(RagReason.GOVERNANCE_DENIED) { f.rag().index(LocalDocument("d", "apples", "private")) }; check(f.embeddingCalls == 0)
    }
    test("metadata audit omits source and query text") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples-private-document", "private")); rag.answer("apples-private-query")
        check(f.auditEvents.isNotEmpty() && f.auditEvents.none { it.toString().contains("apples") })
    }
    test("cancellation leaves index unchanged") { f ->
        val rag = f.rag(); f.delayEmbedding = true
        coroutineScope { val job = launch { rag.index(LocalDocument("d", "apples", "private")) }; delay(30); job.cancelAndJoin() }
        check(rag.indexStats().documents == 0 && f.answerCalls == 0)
    }
    test("remove clear and close enforce lifecycle") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples", "private")); check(rag.remove("d").documents == 0)
        rag.index(LocalDocument("d", "apples", "private")); rag.clear(); check(rag.indexStats().chunks == 0)
        rag.close(); expectRag(RagReason.CLOSED) { rag.answer("apples") }
    }
    test("terminal answer audit failure suppresses answer and sources") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples", "private"))
        f.failAuditStage = "terminal"; f.failAnswerAuditOnly = true
        val result = rag.answer("apples"); check(result.completion is Completion.Denied && result.sources.isEmpty() && f.answerCalls == 1)
    }
    test("access revoked during SLM inference suppresses delivery") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples", "private")); f.revokeOnAnswer = true
        expectRag(RagReason.ACCESS_DENIED) { rag.answer("apples") }; check(f.answerCalls == 1)
    }
    test("multi-chunk partial embedding never replaces existing document") { f ->
        val rag = f.rag(RagLimits(chunkCodePoints = 16, overlapCodePoints = 0)); val before = rag.index(LocalDocument("d", "apples", "private"))
        expectRag(RagReason.GOVERNANCE_DENIED) { rag.index(LocalDocument("d", "apples".padEnd(16) + "blocked-secret", "private")) }
        check(f.embeddingCalls == 2 && rag.indexStats() == before)
    }
    test("operation timeout cancels without committing") { f ->
        val rag = f.rag(RagLimits(operationTimeoutMs = 100)); f.delayEmbedding = true
        expectRag(RagReason.DEADLINE_EXCEEDED) { rag.index(LocalDocument("d", "apples", "private")) }
        check(rag.indexStats().chunks == 0)
    }
    test("cloud descriptors are rejected at construction") { f ->
        try {
            LocalRag(f.edge, "embed", f.embedding.descriptor.copy(kind = ProviderKind.CLOUD), 2, "answer", f.answer.descriptor, "rag", "private", DocumentAccess { _, _ -> true })
            error("Expected local-only validation")
        } catch (_: IllegalArgumentException) { }
        check(f.embeddingCalls == 0 && f.answerCalls == 0)
    }
    test("closing cancels active indexing without closing shared SDK") { f ->
        val rag = f.rag(); f.delayEmbedding = true
        coroutineScope {
            val job = launch { rag.index(LocalDocument("d", "apples", "private")) }
            withTimeout(1000) { while (f.embeddingCalls == 0) delay(5) }
            rag.close(); job.join(); check(job.isCancelled)
        }
        f.delayEmbedding = false
        check(f.edge.generate(Request("apples", "rag", "private", "embed")) is Completion.Approved)
        expectRag(RagReason.CLOSED) { rag.indexStats() }
    }
    test("assembled retrieved context is guarded again before SLM") { f ->
        val rag = f.rag(); rag.index(LocalDocument("d", "apples", "private")); f.blockComposedPrompt = true
        val result = rag.answer("apples")
        val denied = result.completion
        check(denied is Completion.Denied && denied.reason == Reason.GUARD_BLOCKED && result.sources.isEmpty() && f.answerCalls == 0)
        check(f.embeddingCalls == 2)
    }
    test("persistent collection survives RAG close and fresh instance") { f ->
        val identity = RagIndexIdentity("embedding", "host-embedding-v1", 2, "rag", "private", 512, 64)
        fun storage() = EncryptedBlobStore(FileAtomicBlobStore(f.directory, "vectors", 4_194_304), f.storageKey, "rag-persistent")
        val store = EncryptedRagIndexStore.create(storage(), identity, RagStorageLimits())
        val rag = f.rag(store = store); rag.index(LocalDocument("persisted", "apples-private-persistent", "private")); rag.close()
        val reopened = f.rag(store = EncryptedRagIndexStore.open(storage(), identity))
        check(reopened.indexStats().documents == 1 && reopened.answer("apples").sources.first().documentId == "persisted")
        check(!f.directory.resolve("vectors").readBytes().toString(Charsets.ISO_8859_1).contains("apples-private-persistent"))
        reopened.close()
    }
    test("persistent indexing denies without partial publication") { f ->
        val identity = RagIndexIdentity("embedding", "host-embedding-v1", 2, "rag", "private", 512, 64)
        val storage = EncryptedBlobStore(FileAtomicBlobStore(f.directory, "vectors", 4_194_304), f.storageKey, "rag-persistent")
        val store = EncryptedRagIndexStore.create(storage, identity, RagStorageLimits())
        val rag = f.rag(store = store)
        expectRag(RagReason.GOVERNANCE_DENIED) { rag.index(LocalDocument("blocked", "blocked-secret", "private")) }
        check(EncryptedRagIndexStore.inspect(storage).stats.documents == 0 && f.embeddingCalls == 0)
        rag.close()
    }
    test("persistent storage ceiling denies before embedding") { f ->
        val identity = RagIndexIdentity("embedding", "host-embedding-v1", 2, "rag", "private", 512, 64)
        val storage = EncryptedBlobStore(FileAtomicBlobStore(f.directory, "vectors", 4_194_304), f.storageKey, "rag-persistent")
        val store = EncryptedRagIndexStore.create(storage, identity, RagStorageLimits(maxBytes = 1024))
        expectRag(RagReason.RESOURCE_LIMIT) { f.rag(store = store).index(LocalDocument("too_large", "x".repeat(2000), "private")) }
        check(f.embeddingCalls == 0 && store.snapshot().stats().chunks == 0)
    }
    test("collection changed during SLM computation suppresses stale answer") { f ->
        val identity = RagIndexIdentity("embedding", "host-embedding-v1", 2, "rag", "private", 512, 64)
        val store = InMemoryRagIndexStore(identity, RagStorageLimits())
        val rag = f.rag(store = store); rag.index(LocalDocument("source", "apples", "private"))
        f.onAnswer = { val snapshot = store.snapshot(); store.remove("source", snapshot.revision) }
        expectRag(RagReason.STORAGE_CONFLICT) { rag.answer("apples") }; check(f.answerCalls == 1)
    }
    test("closed collection during SLM computation suppresses answer") { f ->
        val identity = RagIndexIdentity("embedding", "host-embedding-v1", 2, "rag", "private", 512, 64)
        val store = InMemoryRagIndexStore(identity, RagStorageLimits())
        val rag = f.rag(store = store); rag.index(LocalDocument("source", "apples", "private"))
        f.onAnswer = { store.close() }
        expectRag(RagReason.CLOSED) { rag.answer("apples") }; check(f.answerCalls == 1)
    }
    test("empty collection avoids query embedding and SLM work") { f ->
        expectRag(RagReason.NO_CONTEXT) { f.rag().answer("apples") }
        check(f.embeddingCalls == 0 && f.answerCalls == 0)
    }
    test("RAG CPU work and access callbacks leave caller UI thread") { f ->
        val ui = java.util.concurrent.Executors.newSingleThreadExecutor { runnable -> Thread(runnable, "rag-test-ui") }.asCoroutineDispatcher()
        try {
            val rag = LocalRag(f.edge, "embed", f.embedding.descriptor, 2, "answer", f.answer.descriptor, "rag", "private",
                DocumentAccess { _, _ -> check(Thread.currentThread().name != "rag-test-ui"); true })
            withContext(ui) {
                check(Thread.currentThread().name == "rag-test-ui")
                rag.index(LocalDocument("d", "apples", "private"))
                check(rag.answer("apples").completion is Completion.Approved)
                check(Thread.currentThread().name == "rag-test-ui")
                rag.close()
            }
        } finally { ui.close() }
    }
    test("caller timeout remains coroutine cancellation") { f ->
        f.delayEmbedding = true
        try {
            withTimeout(50) { f.rag().index(LocalDocument("d", "apples", "private")) }
            error("Expected caller timeout")
        } catch (_: TimeoutCancellationException) { }
        check(f.answerCalls == 0)
    }
    return passed
}
