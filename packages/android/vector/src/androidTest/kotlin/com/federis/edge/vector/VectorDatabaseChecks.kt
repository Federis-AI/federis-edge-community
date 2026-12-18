package com.federis.edge.vector

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import android.database.sqlite.SQLiteDatabase
import android.content.ContentValues
import com.federis.edge.rag.*
import com.federis.edge.*
import kotlinx.coroutines.*
import java.io.File
import java.util.UUID

/** Dedicated-device native checks. Synthetic vectors only; no model, Internet or document import. */
class VectorDatabaseChecks : Instrumentation() {
    override fun onCreate(arguments: Bundle?) { super.onCreate(arguments); start() }
    override fun onStart() {
        val id = "check_" + UUID.randomUUID().toString().replace("-", "").take(16)
        var owner: AndroidVectorDatabase? = null
        var facade: AndroidLocalRag? = null
        var edge: FederisEdge? = null
        var count = 0
        var result = Activity.RESULT_CANCELED
        var report = "FAIL: native vector database initialization\n"
        var allowed = true
        val access = VectorDatabaseAccess { _, _, _ -> allowed }
        val identity = RagIndexIdentity("embedding", "pinned-embedding-v1", 2, "rag", "private", 512, 64)
        fun passed(name: String) { count++; sendStatus(0, Bundle().apply { putString("stream", "PASS $name\n"); putInt("current", count) }) }
        try {
            runBlocking {
                owner = AndroidVectorDatabase.install(targetContext, id, access)
                var database = owner!!
                check(database.inspect().schemaVersion == 1 && database.listCollections().isEmpty()); passed("Install native encrypted SQLite schema")
                try { AndroidVectorDatabase.open(targetContext, id, access); error("Expected lease denial") } catch (e: VectorDatabaseException) { check(e.reason == VectorReason.BUSY) }; passed("Exclusive manager lease")
                allowed = false
                try { database.inspect(); error("Expected authorization denial") } catch (e: VectorDatabaseException) { check(e.reason == VectorReason.ACCESS_DENIED) }
                allowed = true; passed("Management access fails closed")
                val collection = database.createCollection("documents", identity)
                collection.replace("apple", listOf(RagStoredChunk("apple", 0, "private-native-vector-source-marker", doubleArrayOf(1.0, 0.0))), 0)
                collection.replace("orange", listOf(RagStoredChunk("orange", 0, "Other local source", doubleArrayOf(0.0, 1.0))), 1)
                check(collection.search(doubleArrayOf(1.0, 0.0), 1, 0.5, DocumentAccess { _, _ -> true }).single().documentId == "apple"); passed("Exact cosine retrieval")
                try { collection.search(doubleArrayOf(1.0, 0.0), 1, 0.5, DocumentAccess { _, _ -> false }); error("Expected document denial") } catch (e: RagException) { check(e.reason == RagReason.ACCESS_DENIED) }; passed("Document ACL on retrieval")
                val second = database.openCollection("documents", identity)
                try { second.replace("stale", listOf(RagStoredChunk("stale", 0, "stale", doubleArrayOf(1.0, 0.0))), 0); error("Expected conflict") } catch (e: RagException) { check(e.reason == RagReason.STORAGE_CONFLICT) }; passed("Revision conflict prevents lost update")
                collection.close(); second.close(); database.close(); owner = null
                val file = File(targetContext.noBackupFilesDir, "federis-vector/$id.sqlite")
                check(!file.readBytes().toString(Charsets.ISO_8859_1).contains("private-native-vector-source-marker")); passed("No plaintext document payload in SQLite file")
                owner = AndroidVectorDatabase.open(targetContext, id, access); database = owner!!
                val reopened = database.openCollection("documents", identity)
                check(reopened.snapshot().stats().documents == 2); passed("Collections survive manager reopen")
                try { database.openCollection("documents", identity.copy(embeddingModelId = "other-model")); error("Expected incompatible model") } catch (e: RagException) { check(e.reason == RagReason.INDEX_INCOMPATIBLE) }; passed("Pinned model identity")
                // A >2 MiB encrypted collection crosses many small SQLite blob pages without a giant cursor row.
                val wideIdentity = identity.copy(dimensions = 512)
                val wide = database.createCollection("wide", wideIdentity, RagStorageLimits(maxChunks = 600, maxBytes = 3_000_000))
                val vector = DoubleArray(512) { if (it == 0) 1.0 else 0.0 }
                wide.replace("wide_doc", List(520) { RagStoredChunk("wide_doc", it, "local bounded fixture", vector) }, 0)
                check(wide.snapshot().stats().chunks == 520); passed("Multi-megabyte collection uses bounded SQLite pages")
                database.checkIntegrity(); database.deleteCollection("wide"); database.compact(); passed("Integrity inspection deletion and compaction")
                database.deleteCollection("documents"); database.createCollection("documents", identity).close()
                try { reopened.snapshot(); error("Stale handle revived") } catch (e: VectorDatabaseException) { check(e.reason == VectorReason.COLLECTION_NOT_FOUND) }; passed("Deleted generations cannot be resurrected")
                reopened.close(); database.close(); owner = null
                // Valid SQLite structure with damaged encrypted catalog must fail closed and remain untouched.
                SQLiteDatabase.openDatabase(file.absolutePath, null, SQLiteDatabase.OPEN_READWRITE).use { raw ->
                    val bytes = raw.query("pages", arrayOf("payload"), "name=? AND ordinal=0", arrayOf("catalog"), null, null, null).use { cursor -> check(cursor.moveToFirst()); cursor.getBlob(0) }
                    bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
                    raw.update("pages", ContentValues().apply { put("payload", bytes) }, "name=? AND ordinal=0", arrayOf("catalog"))
                }
                try { AndroidVectorDatabase.open(targetContext, id, access); error("Tampered catalog accepted") } catch (e: VectorDatabaseException) { check(e.reason == VectorReason.STORAGE_UNAVAILABLE || e.reason == VectorReason.STORAGE_INVALID) }; passed("Encrypted catalog corruption is not reset")
                AndroidVectorDatabase.uninstall(targetContext, id, access)
                check(!file.exists()); passed("Explicit corrupt-database removal")
                owner = AndroidVectorDatabase.install(targetContext, id, access); database = owner!!
                check(database.listCollections().isEmpty()); database.uninstall(); owner = null
                check(!file.exists()); passed("Clean reinstall and database/key uninstall")
                val pair = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair()
                val key = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
                val policyFile = File(targetContext.noBackupFilesDir, "$id-policy")
                val policyState = EncryptedBlobStore(FileAtomicBlobStore(policyFile, "policy"), key, id)
                val now = System.currentTimeMillis()
                val policy = Policy(1, now - 1000, now + 120_000,
                    listOf(Route("local-embedding", "encoder", "fixture-encoder", ProviderKind.LOCAL), Route("local-slm", "answer", "fixture-slm", ProviderKind.LOCAL)),
                    setOf("local-document-qa"), setOf("private"), listOf("input"), listOf("output"))
                val signed = PolicyAuthoring.signPolicy(policy, "test", PolicyPayloadSigner { payload -> java.security.Signature.getInstance("SHA256withECDSA").apply { initSign(pair.private); update(payload) }.sign() })
                var modelCalls = 0
                val encoder = LocalEmbeddingProvider("encoder", "fixture-encoder", 2, LocalEmbeddingRuntime { _, _ -> modelCalls++; floatArrayOf(1f, 0f) })
                val answer = HostLocalProvider("answer", "fixture-slm", LocalRuntime { _, _, output -> modelCalls++; output.append("Local test evidence."); 4 })
                val audit = object : AuditStore {
                    override suspend fun append(event: AuditEvent) = Unit
                    override suspend fun export(consent: Boolean): List<AuditEvent> = emptyList()
                    override suspend fun close() = Unit
                }
                edge = FederisEdge.initialize(EdgeConfig("local-slm", setOf("local-embedding", "local-slm"), setOf("local-document-qa"), setOf("private")),
                    signed, SignedPolicyVerifier(mapOf("test" to pair.public), policyState), mapOf("encoder" to encoder, "answer" to answer),
                    mapOf("input" to LiteralBlockGuard("input", listOf("blocked-input")), "output" to LiteralBlockGuard("output", listOf("blocked-output"))),
                    ContextResolver { TrustedContext(Assurance.PLATFORM_VERIFIED, setOf("local-document-qa"), setOf("private")) },
                    ResourceProbe { ResourceState(Long.MAX_VALUE, 100) }, audit)
                val config = AndroidRagConfig(id)
                fun phase(name: String) = sendStatus(0, Bundle().apply { putString("stream", "RAG fixture stage: $name\n") })
                phase("open"); facade = withTimeout(30_000) { AndroidLocalRag.open(targetContext, edge!!, encoder, answer, config, access, DocumentAccess { _, _ -> true }) }
                phase("index"); withTimeout(30_000) { facade!!.index(LocalDocument("source", "Synthetic local source.", "private")) }
                phase("answer"); check(withTimeout(30_000) { facade!!.answer("What is recorded?") }.completion is Completion.Approved)
                phase("close"); facade!!.close(); facade = null
                passed("Persistent RAG facade indexes and answers through governed routes")
                val incompatible = LocalEmbeddingProvider("encoder", "other-model", 2, LocalEmbeddingRuntime { _, _ -> error("Must never execute") })
                try { AndroidLocalRag.open(targetContext, edge!!, incompatible, answer, config, access, DocumentAccess { _, _ -> true }); error("Expected model mismatch") }
                catch (e: RagException) { check(e.reason == RagReason.INDEX_INCOMPATIBLE) }
                facade = AndroidLocalRag.open(targetContext, edge!!, encoder, answer, config, access, DocumentAccess { _, _ -> true })
                check(facade!!.indexStats().documents == 1); passed("RAG reopen pins model and failed open releases database lease")
                val beforeCalls = modelCalls
                try { facade!!.index(LocalDocument("blocked", "blocked-input", "private")); error("Expected governed denial") }
                catch (e: RagException) { check(e.reason == RagReason.GOVERNANCE_DENIED) }
                check(modelCalls == beforeCalls && facade!!.indexStats().documents == 1); passed("RAG facade denial reaches no runtime and preserves index")
                facade!!.close(); facade = null
                try { AndroidLocalRag.open(targetContext, edge!!, encoder, answer, config, VectorDatabaseAccess { _, _, _ -> false }, DocumentAccess { _, _ -> true }); error("Expected administrative denial") }
                catch (e: VectorDatabaseException) { check(e.reason == VectorReason.ACCESS_DENIED) }
                check(modelCalls == beforeCalls); passed("RAG facade requires explicit administrative authorization")
                edge!!.close(); edge = null; policyFile.deleteRecursively()
                AndroidVectorDatabase.uninstall(targetContext, id, access)

                // Mixed-media library evaluation (Issue #8): images, video frames, scanned PDFs, top-k, reopen latency, revocation, deletion, batch limits
                val evalDb = AndroidVectorDatabase.install(targetContext, "${id}_eval", access)
                try {
                    val evalId = RagIndexIdentity("embedding", "pinned-embedding-v1", 2, "rag", "private", 512, 64)
                    val col = evalDb.createCollection("mixed_library", evalId, RagStorageLimits(maxChunks = 16, maxBytes = 1_000_000))
                    var rev = 0L
                    val tIdx0 = android.os.SystemClock.elapsedRealtimeNanos()
                    for (i in 1..6) col.replace("img-$i", listOf(RagStoredChunk("img-$i", 0, "image-$i", if (i <= 3) doubleArrayOf(1.0, 0.0) else doubleArrayOf(0.0, 1.0))), rev++)
                    for (f in 0 until 4) col.replace("vid-1-f$f", listOf(RagStoredChunk("vid-1-f$f", f, "frame-$f", if (f < 2) doubleArrayOf(1.0, 0.0) else doubleArrayOf(0.0, 1.0))), rev++)
                    col.replace("pdf-1", listOf(RagStoredChunk("pdf-1", 0, "Valve pressure 42 PSI nominal", doubleArrayOf(1.0, 0.0))), rev++)
                    val idxMs = (android.os.SystemClock.elapsedRealtimeNanos() - tIdx0) / 1_000_000L
                    try { col.replace("overflow", List(20) { RagStoredChunk("overflow", it, "x", doubleArrayOf(1.0, 0.0)) }, rev); error("Expected batch limit") }
                    catch (e: RagException) { check(e.reason == RagReason.RESOURCE_LIMIT) }
                    col.close(); evalDb.close()

                    val tRe0 = android.os.SystemClock.elapsedRealtimeNanos()
                    val evalReopen = AndroidVectorDatabase.open(targetContext, "${id}_eval", access)
                    val evalCol = evalReopen.openCollection("mixed_library", evalId)
                    var allowPdf = true
                    val acl = DocumentAccess { docId, _ -> allowPdf || docId != "pdf-1" }
                    val topK = evalCol.search(doubleArrayOf(1.0, 0.0), 6, 0.5, acl)
                    val reopenMs = (android.os.SystemClock.elapsedRealtimeNanos() - tRe0) / 1_000_000L
                    check(topK.map { it.documentId }.toSet() == setOf("img-1", "img-2", "img-3", "vid-1-f0", "vid-1-f1", "pdf-1"))
                    allowPdf = false
                    try { evalCol.search(doubleArrayOf(1.0, 0.0), 6, 0.5, acl); error("Expected revoked ACL denial") }
                    catch (e: RagException) { check(e.reason == RagReason.ACCESS_DENIED) }
                    evalCol.close(); evalReopen.deleteCollection("mixed_library")
                    check(evalReopen.listCollections().isEmpty())
                    evalReopen.uninstall()
                    passed("Mixed-media library eval (11 items, idx=${idxMs}ms, reopen=${reopenMs}ms, topK=1.0, revoke/delete/batchLimit OK)")
                } finally {
                    runCatching { AndroidVectorDatabase.uninstall(targetContext, "${id}_eval", access) }
                }
            }
            result = Activity.RESULT_OK; report = "PASS: $count native Android vector database checks\n"
        } catch (e: Exception) { android.util.Log.e("FederisVectorChecks", "native synthetic test failure", e); report = "FAIL: native vector database after $count checks (${e.javaClass.simpleName})\n" }
        finally {
            runBlocking { facade?.close(); edge?.close(); owner?.close(); allowed = true; try { AndroidVectorDatabase.uninstall(targetContext, id, access) } catch (_: Exception) { }; File(targetContext.noBackupFilesDir, "$id-policy").deleteRecursively() }
        }
        finish(result, Bundle().apply { putString("stream", report) })
    }
}
