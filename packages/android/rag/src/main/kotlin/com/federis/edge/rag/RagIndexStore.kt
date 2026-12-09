package com.federis.edge.rag

import com.federis.edge.EncryptedBlobStore
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.*
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs
import kotlin.math.sqrt

/** Pin the declared vector space, security domain and chunking scheme across process restarts. */
data class RagIndexIdentity(
    val embeddingProviderId: String, val embeddingModelId: String, val dimensions: Int,
    val purpose: String, val classification: String, val chunkCodePoints: Int, val overlapCodePoints: Int
) {
    init {
        require(listOf(embeddingProviderId, embeddingModelId, purpose, classification).all { it.isNotBlank() && it.toByteArray(Charsets.UTF_8).size <= 256 })
        require(dimensions in 1..4096 && chunkCodePoints in 16..4096 && overlapCodePoints in 0 until chunkCodePoints)
    }
}
data class RagStorageLimits(val maxDocuments: Int = 32, val maxChunks: Int = 2048, val maxBytes: Long = 1_048_576) {
    init { require(maxDocuments in 1..1024 && maxChunks in 1..16_384 && maxBytes in 1024..64L * 1024 * 1024) }
}
/** Immutable record. The adapter interface contains sensitive content; keep it in the trusted host. */
class RagStoredChunk(val documentId: String, val ordinal: Int, val text: String, vector: DoubleArray) {
    private val values = normalizedVector(vector)
    val dimensions: Int get() = values.size
    val estimatedBytes: Long = text.toByteArray(Charsets.UTF_8).size.toLong() + values.size * 8L + 256
    init {
        require(documentId.matches(Regex("[A-Za-z0-9_-]{1,64}")) && ordinal in 0..16_383)
        require(text.isNotBlank() && text.length <= 16_384 && utf8(text).size <= 16_384)
    }
    fun vectorCopy(): DoubleArray = values.copyOf()
    fun cosine(normalizedQuery: DoubleArray): Double {
        require(normalizedQuery.size == values.size)
        var score = 0.0
        for (i in values.indices) score += values[i] * normalizedQuery[i]
        return score.coerceIn(-1.0, 1.0)
    }
}
class RagIndexSnapshot(val revision: Long, documents: Map<String, List<RagStoredChunk>>) {
    val documents: Map<String, List<RagStoredChunk>> = Collections.unmodifiableMap(documents.mapValues { Collections.unmodifiableList(it.value.toList()) })
    fun stats() = RagIndexStats(documents.size, documents.values.sumOf { it.size }, documents.values.sumOf { list -> list.sumOf { it.estimatedBytes } })
}
/** Replaceable storage port. Mutations compare revisions to prevent lost updates between handles. */
interface RagIndexStore {
    val identity: RagIndexIdentity
    val storageLimits: RagStorageLimits
    suspend fun snapshot(): RagIndexSnapshot
    suspend fun replace(documentId: String, chunks: List<RagStoredChunk>, expectedRevision: Long): RagIndexSnapshot
    suspend fun remove(documentId: String, expectedRevision: Long): RagIndexSnapshot
    suspend fun clear(expectedRevision: Long): RagIndexSnapshot
    suspend fun close()
}
class InMemoryRagIndexStore(override val identity: RagIndexIdentity, override val storageLimits: RagStorageLimits) : RagIndexStore {
    private val lock = Mutex()
    private var state = RagIndexSnapshot(0, emptyMap())
    private var closed = false
    override suspend fun snapshot() = lock.withLock { checkOpen(); state }
    override suspend fun replace(documentId: String, chunks: List<RagStoredChunk>, expectedRevision: Long) = lock.withLock {
        checkOpen(); currentCoroutineContext().ensureActive()
        state = mutation(state, identity, storageLimits, expectedRevision, documentId, chunks.toList(), false); state
    }
    override suspend fun remove(documentId: String, expectedRevision: Long) = lock.withLock {
        checkOpen(); currentCoroutineContext().ensureActive()
        state = mutation(state, identity, storageLimits, expectedRevision, documentId, null, false); state
    }
    override suspend fun clear(expectedRevision: Long) = lock.withLock {
        checkOpen(); currentCoroutineContext().ensureActive()
        state = mutation(state, identity, storageLimits, expectedRevision, null, null, true); state
    }
    override suspend fun close() = lock.withLock { state = RagIndexSnapshot(0, emptyMap()); closed = true }
    private fun checkOpen() { if (closed) throw RagException(RagReason.CLOSED) }
}

data class RagIndexMetadata(val identity: RagIndexIdentity, val storageLimits: RagStorageLimits, val revision: Long, val stats: RagIndexStats)
/** Authenticated persistent store over a host atomic backend; no plaintext persistence or network. */
class EncryptedRagIndexStore private constructor(
    private val storage: EncryptedBlobStore,
    override val identity: RagIndexIdentity,
    override val storageLimits: RagStorageLimits,
    private val maxEncodedBytes: Int
) : RagIndexStore {
    private val closed = AtomicBoolean(false)
    companion object {
        fun create(storage: EncryptedBlobStore, identity: RagIndexIdentity, limits: RagStorageLimits, maxEncodedBytes: Int = 4_194_304): EncryptedRagIndexStore {
            require(maxEncodedBytes in 4096..67_108_864)
            if (limits.maxBytes + 2048 > maxEncodedBytes) throw RagException(RagReason.RESOURCE_LIMIT)
            storageGuard {
                storage.transaction { bytes ->
                    if (bytes != null) throw RagException(RagReason.STORAGE_CONFLICT)
                    encode(identity, limits, RagIndexSnapshot(0, emptyMap()), maxEncodedBytes) to Unit
                }
            }
            return EncryptedRagIndexStore(storage, identity, limits, maxEncodedBytes)
        }
        fun open(storage: EncryptedBlobStore, identity: RagIndexIdentity, maxEncodedBytes: Int = 4_194_304): EncryptedRagIndexStore {
            val metadata = inspect(storage, maxEncodedBytes)
            if (metadata.identity != identity) throw RagException(RagReason.INDEX_INCOMPATIBLE)
            return EncryptedRagIndexStore(storage, identity, metadata.storageLimits, maxEncodedBytes)
        }
        fun inspect(storage: EncryptedBlobStore, maxEncodedBytes: Int = 4_194_304): RagIndexMetadata = storageGuard {
            require(maxEncodedBytes in 1024..67_108_864)
            storage.transaction { bytes ->
                val decoded = decode(bytes ?: throw RagException(RagReason.STORAGE_UNAVAILABLE), maxEncodedBytes)
                null to RagIndexMetadata(decoded.first, decoded.second, decoded.third.revision, decoded.third.stats())
            }
        }
    }
    override suspend fun snapshot(): RagIndexSnapshot = execute { state -> state }
    override suspend fun replace(documentId: String, chunks: List<RagStoredChunk>, expectedRevision: Long): RagIndexSnapshot {
        val owned = chunks.toList()
        return execute(true) { mutation(it, identity, storageLimits, expectedRevision, documentId, owned, false) }
    }
    override suspend fun remove(documentId: String, expectedRevision: Long) = execute(true) { mutation(it, identity, storageLimits, expectedRevision, documentId, null, false) }
    override suspend fun clear(expectedRevision: Long) = execute(true) { mutation(it, identity, storageLimits, expectedRevision, null, null, true) }
    override suspend fun close() { closed.set(true) }
    private suspend fun execute(write: Boolean = false, operation: (RagIndexSnapshot) -> RagIndexSnapshot): RagIndexSnapshot = withContext(Dispatchers.IO) {
        val job = currentCoroutineContext()[Job]!!
        storageGuard {
            if (closed.get()) throw RagException(RagReason.CLOSED)
            storage.transaction { bytes ->
                job.ensureActive()
                val (storedIdentity, limits, state) = decode(bytes ?: throw RagException(RagReason.STORAGE_UNAVAILABLE), maxEncodedBytes)
                if (storedIdentity != identity || limits != storageLimits) throw RagException(RagReason.INDEX_INCOMPATIBLE)
                val next = operation(state)
                job.ensureActive()
                if (closed.get()) throw RagException(RagReason.CLOSED)
                (if (write && next !== state) encode(identity, limits, next, maxEncodedBytes) else null) to next
            }
        }
    }
}

private fun mutation(state: RagIndexSnapshot, identity: RagIndexIdentity, limits: RagStorageLimits, expected: Long,
                     id: String?, chunks: List<RagStoredChunk>?, clear: Boolean): RagIndexSnapshot {
    if (state.revision != expected) throw RagException(RagReason.STORAGE_CONFLICT)
    if (id != null && !id.matches(Regex("[A-Za-z0-9_-]{1,64}"))) throw RagException(RagReason.INVALID_DOCUMENT)
    val documents = state.documents.toMutableMap()
    if (clear) documents.clear() else if (chunks == null) documents.remove(id) else {
        if (chunks.isEmpty() || chunks.any { it.documentId != id || it.dimensions != identity.dimensions } || chunks.map { it.ordinal }.distinct().size != chunks.size)
            throw RagException(RagReason.INVALID_VECTOR)
        documents[id!!] = chunks.sortedBy { it.ordinal }
    }
    if (state.revision == Long.MAX_VALUE) throw RagException(RagReason.RESOURCE_LIMIT)
    val next = RagIndexSnapshot(state.revision + 1, documents)
    checkBounds(next, identity, limits)
    return next
}
private fun checkBounds(state: RagIndexSnapshot, identity: RagIndexIdentity, limits: RagStorageLimits) {
    val stats = state.stats()
    if (stats.documents > limits.maxDocuments || stats.chunks > limits.maxChunks || stats.estimatedBytes > limits.maxBytes) throw RagException(RagReason.RESOURCE_LIMIT)
    if (state.documents.any { (id, chunks) -> chunks.isEmpty() || chunks.any { it.documentId != id || it.dimensions != identity.dimensions } || chunks.map { it.ordinal }.distinct().size != chunks.size })
        throw RagException(RagReason.STORAGE_INVALID)
}
private fun encode(identity: RagIndexIdentity, limits: RagStorageLimits, state: RagIndexSnapshot, max: Int): ByteArray {
    checkBounds(state, identity, limits)
    // Estimated bytes dominate encoded record size; reject before allocating large output buffers.
    if (state.stats().estimatedBytes + 2048 > max) throw RagException(RagReason.RESOURCE_LIMIT)
    val result = ByteArrayOutputStream()
    DataOutputStream(result).use { out ->
        out.writeInt(0x46564442); out.writeInt(1)
        for (field in listOf(identity.embeddingProviderId, identity.embeddingModelId, identity.purpose, identity.classification)) out.writeString(field)
        out.writeInt(identity.dimensions); out.writeInt(identity.chunkCodePoints); out.writeInt(identity.overlapCodePoints)
        out.writeInt(limits.maxDocuments); out.writeInt(limits.maxChunks); out.writeLong(limits.maxBytes); out.writeLong(state.revision)
        out.writeInt(state.documents.size)
        for ((id, chunks) in state.documents.toSortedMap()) {
            out.writeString(id); out.writeInt(chunks.size)
            for (chunk in chunks.sortedBy { it.ordinal }) {
                out.writeInt(chunk.ordinal); out.writeString(chunk.text)
                for (value in chunk.vectorCopy()) out.writeDouble(value)
            }
        }
    }
    val bytes = result.toByteArray()
    if (bytes.size > max) throw RagException(RagReason.RESOURCE_LIMIT)
    return bytes
}
private fun decode(bytes: ByteArray, max: Int): Triple<RagIndexIdentity, RagStorageLimits, RagIndexSnapshot> {
    if (bytes.size > max) throw RagException(RagReason.STORAGE_INVALID)
    try {
        DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            if (input.readInt() != 0x46564442 || input.readInt() != 1) throw RagException(RagReason.INDEX_INCOMPATIBLE)
            val provider = input.readString(256); val model = input.readString(256); val purpose = input.readString(256); val classification = input.readString(256)
            val identity = RagIndexIdentity(provider, model, input.readInt(), purpose, classification, input.readInt(), input.readInt())
            val limits = RagStorageLimits(input.readInt(), input.readInt(), input.readLong())
            if (limits.maxBytes + 2048 > max) throw RagException(RagReason.STORAGE_INVALID)
            val revision = input.readLong(); if (revision < 0) throw RagException(RagReason.STORAGE_INVALID)
            val count = input.readInt(); if (count !in 0..limits.maxDocuments) throw RagException(RagReason.STORAGE_INVALID)
            val documents = linkedMapOf<String, List<RagStoredChunk>>()
            var totalChunks = 0
            repeat(count) {
                val id = input.readString(64); if (!id.matches(Regex("[A-Za-z0-9_-]{1,64}")) || id in documents) throw RagException(RagReason.STORAGE_INVALID)
                val chunks = input.readInt(); if (chunks !in 1..limits.maxChunks - totalChunks) throw RagException(RagReason.STORAGE_INVALID)
                totalChunks += chunks
                val records = List(chunks) {
                    val ordinal = input.readInt(); val text = input.readString(16_384)
                    if (input.available() < identity.dimensions * 8) throw RagException(RagReason.STORAGE_INVALID)
                    val vector = DoubleArray(identity.dimensions) { input.readDouble() }
                    var norm = 0.0; for (value in vector) norm += value * value
                    if (vector.any { !it.isFinite() } || abs(norm - 1.0) > 0.00001) throw RagException(RagReason.STORAGE_INVALID)
                    RagStoredChunk(id, ordinal, text, vector)
                }
                documents[id] = records
            }
            if (input.available() != 0) throw RagException(RagReason.STORAGE_INVALID)
            val state = RagIndexSnapshot(revision, documents); checkBounds(state, identity, limits)
            return Triple(identity, limits, state)
        }
    } catch (e: RagException) { throw e } catch (_: Exception) { throw RagException(RagReason.STORAGE_INVALID) }
}
private fun DataOutputStream.writeString(value: String) { val bytes = utf8(value); writeInt(bytes.size); write(bytes) }
private fun DataInputStream.readString(max: Int): String {
    val size = readInt(); if (size !in 0..max || size > available()) throw RagException(RagReason.STORAGE_INVALID)
    val bytes = ByteArray(size); readFully(bytes)
    return Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
}
private fun utf8(text: String): ByteArray {
    val encoded = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(java.nio.CharBuffer.wrap(text))
    return ByteArray(encoded.remaining()).also { encoded.get(it) }
}
internal fun normalizedVector(vector: DoubleArray): DoubleArray {
    require(vector.size in 1..4096)
    val owned = vector.copyOf()
    require(owned.all { it.isFinite() })
    var norm = 0.0; for (value in owned) norm += value * value
    require(norm.isFinite() && norm > 0)
    val divisor = sqrt(norm)
    return DoubleArray(owned.size) { owned[it] / divisor }
}
private inline fun <T> storageGuard(action: () -> T): T = try { action() }
catch (e: CancellationException) { throw e }
catch (e: RagException) { throw e }
catch (_: Exception) { throw RagException(RagReason.STORAGE_UNAVAILABLE) }
