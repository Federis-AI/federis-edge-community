package com.federis.edge.checks

import com.federis.edge.*
import com.federis.edge.rag.*
import kotlinx.coroutines.*
import java.nio.file.Files
import javax.crypto.KeyGenerator

private class VectorFixture {
    val directory = Files.createTempDirectory("federis-vector-").toFile()
    val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    val identity = RagIndexIdentity("embeddings", "model-v1", 2, "rag", "private", 512, 64)
    fun storage(name: String = "vectors", namespace: String = "vector-test", otherKey: javax.crypto.SecretKey = key) =
        EncryptedBlobStore(FileAtomicBlobStore(directory, name, 4_194_304), otherKey, namespace)
    fun create(limits: RagStorageLimits = RagStorageLimits()) = EncryptedRagIndexStore.create(storage(), identity, limits)
    fun record(id: String, text: String = "private-source-marker-for-vectors", index: Int = 0) = RagStoredChunk(id, index, text, doubleArrayOf(3.0, 4.0))
}
private suspend fun vectorFails(reason: RagReason, operation: suspend () -> Unit) {
    try { operation(); error("Expected $reason") } catch (e: RagException) { check(e.reason == reason) { "Expected $reason got ${e.reason}" } }
}
suspend fun vectorStoreChecks(): Int {
    var passed = 0
    suspend fun test(name: String, operation: suspend (VectorFixture) -> Unit) {
        val f = VectorFixture()
        try { operation(f); passed++; println("PASS vector store: $name") } finally { f.directory.deleteRecursively() }
    }
    test("encrypted create replace reopen with stable revision") { f ->
        val store = f.create(); val result = store.replace("a", listOf(f.record("a")), 0); check(result.revision == 1L)
        store.close(); val reopened = EncryptedRagIndexStore.open(f.storage(), f.identity); check(reopened.snapshot().stats().documents == 1)
        check(reopened.snapshot().documents.getValue("a")[0].vectorCopy().contentEquals(doubleArrayOf(0.6, 0.8)))
    }
    test("persistent payload omits plaintext source") { f ->
        f.create().replace("a", listOf(f.record("a")), 0)
        check(!f.directory.resolve("vectors").readBytes().toString(Charsets.ISO_8859_1).contains("private-source-marker-for-vectors"))
    }
    test("wrong key and namespace deny without recovery writes") { f ->
        f.create(); val before = f.directory.resolve("vectors").readBytes()
        val wrong = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        vectorFails(RagReason.STORAGE_UNAVAILABLE) { EncryptedRagIndexStore.open(f.storage(otherKey = wrong), f.identity) }
        vectorFails(RagReason.STORAGE_UNAVAILABLE) { EncryptedRagIndexStore.open(f.storage(namespace = "other-collection"), f.identity) }
        check(before.contentEquals(f.directory.resolve("vectors").readBytes()))
    }
    test("ciphertext tampering denies and is not reset") { f ->
        f.create(); val file = f.directory.resolve("vectors"); val tampered = file.readBytes().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }; file.writeBytes(tampered)
        vectorFails(RagReason.STORAGE_UNAVAILABLE) { EncryptedRagIndexStore.open(f.storage(), f.identity) }; check(file.readBytes().contentEquals(tampered))
    }
    test("model classification purpose and chunking mismatches rejected") { f ->
        f.create()
        for (identity in listOf(f.identity.copy(embeddingModelId = "model-v2"), f.identity.copy(classification = "public"), f.identity.copy(purpose = "other"), f.identity.copy(chunkCodePoints = 1024)))
            vectorFails(RagReason.INDEX_INCOMPATIBLE) { EncryptedRagIndexStore.open(f.storage(), identity) }
    }
    test("duplicate create never overwrites existing collection") { f ->
        val original = f.create(); original.replace("a", listOf(f.record("a")), 0)
        vectorFails(RagReason.STORAGE_CONFLICT) { f.create() }; check(original.snapshot().revision == 1L)
    }
    test("compare revision prevents cross-handle lost update") { f ->
        val first = f.create(); val second = EncryptedRagIndexStore.open(f.storage(), f.identity)
        coroutineScope {
            val results = listOf(first, second).mapIndexed { i, store -> async { try { store.replace("d$i", listOf(f.record("d$i")), 0); true } catch (e: RagException) { check(e.reason == RagReason.STORAGE_CONFLICT); false } } }.awaitAll()
            check(results.count { it } == 1 && first.snapshot().stats().documents == 1)
        }
    }
    test("failed size bound leaves committed revision intact") { f ->
        val store = f.create(RagStorageLimits(maxBytes = 1024)); store.replace("a", listOf(f.record("a")), 0)
        vectorFails(RagReason.RESOURCE_LIMIT) { store.replace("b", listOf(f.record("b", "x".repeat(1000))), 1) }
        check(store.snapshot().revision == 1L && store.snapshot().stats().documents == 1)
    }
    test("invalid dimensions and duplicate chunk ordinals never commit") { f ->
        val store = f.create()
        vectorFails(RagReason.INVALID_VECTOR) { store.replace("a", listOf(RagStoredChunk("a", 0, "text", doubleArrayOf(1.0))), 0) }
        vectorFails(RagReason.INVALID_VECTOR) { store.replace("a", listOf(f.record("a"), f.record("a")), 0) }
        check(store.snapshot().revision == 0L)
    }
    test("snapshot lists and vectors do not permit mutation") { f ->
        val store = f.create(); val snapshot = store.replace("a", listOf(f.record("a")), 0)
        snapshot.documents.getValue("a")[0].vectorCopy()[0] = 99.0
        check(runCatching { (snapshot.documents as MutableMap).clear() }.isFailure)
        check(store.snapshot().documents.getValue("a")[0].vectorCopy()[0] == 0.6)
    }
    test("unknown schema and trailing payload denied without migration") { f ->
        f.create(); val valid = f.storage().transaction { null to it!!.copyOf() }
        f.storage().transaction { valid.copyOf().also { it[7] = 99 } to Unit }
        vectorFails(RagReason.INDEX_INCOMPATIBLE) { EncryptedRagIndexStore.open(f.storage(), f.identity) }
        f.storage().transaction { valid + byteArrayOf(9) to Unit }
        vectorFails(RagReason.STORAGE_INVALID) { EncryptedRagIndexStore.open(f.storage(), f.identity) }
    }
    test("remove clear reopen and handle closure") { f ->
        val store = f.create(); store.replace("a", listOf(f.record("a")), 0); store.replace("b", listOf(f.record("b")), 1)
        check(store.remove("a", 2).stats().documents == 1); store.clear(3); store.close()
        vectorFails(RagReason.CLOSED) { store.snapshot() }
        check(EncryptedRagIndexStore.open(f.storage(), f.identity).snapshot().stats().documents == 0)
    }
    test("failed atomic backing write does not publish replacement") { f ->
        val store = f.create(); store.replace("a", listOf(f.record("a")), 0)
        val before = f.directory.resolve("vectors").readBytes()
        val failing = object : AtomicBlobStore {
            val base = FileAtomicBlobStore(f.directory, "vectors", 4_194_304)
            override fun <T> transaction(operation: (ByteArray?) -> Pair<ByteArray?, T>): T = base.transaction { bytes ->
                val next = operation(bytes); if (next.first != null && !next.first!!.contentEquals(bytes ?: byteArrayOf())) throw java.io.IOException("disk full"); next
            }
        }
        val reopened = EncryptedRagIndexStore.open(EncryptedBlobStore(failing, f.key, "vector-test"), f.identity)
        vectorFails(RagReason.STORAGE_UNAVAILABLE) { reopened.replace("b", listOf(f.record("b")), 1) }
        check(before.contentEquals(f.directory.resolve("vectors").readBytes()))
    }
    return passed
}
