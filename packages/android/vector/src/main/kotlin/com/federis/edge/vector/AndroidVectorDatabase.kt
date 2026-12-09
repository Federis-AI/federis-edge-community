package com.federis.edge.vector

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import com.federis.edge.*
import com.federis.edge.android.AndroidSecureStores
import com.federis.edge.rag.*
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.*
import java.nio.channels.FileLock
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.sqrt

enum class VectorReason { ACCESS_DENIED, NOT_INSTALLED, BUSY, CLOSED, KEY_UNAVAILABLE, SCHEMA_UNSUPPORTED, STORAGE_INVALID, STORAGE_UNAVAILABLE, LIMIT_EXCEEDED, COLLECTION_EXISTS, COLLECTION_NOT_FOUND }
class VectorDatabaseException(val reason: VectorReason) : Exception(reason.name)
enum class VectorAction { INSTALL, OPEN, LIST, INSPECT, CREATE_COLLECTION, READ_COLLECTION, WRITE_COLLECTION, DELETE_COLLECTION, COMPACT, UNINSTALL }
/** Required host administrative authorization; IDs are opaque, never filenames or identity claims. */
fun interface VectorDatabaseAccess { suspend fun authorize(databaseId: String, collectionId: String?, action: VectorAction): Boolean }
data class VectorDatabaseLimits(val maxCollections: Int = 8, val maxCollectionBytes: Int = 4_194_304, val maxDatabaseBytes: Long = 67_108_864, val operationTimeoutMs: Long = 30_000) {
    init {
        require(maxCollections in 1..32 && maxCollectionBytes in 65_536..8_388_608)
        require(maxDatabaseBytes in 4_194_304..268_435_456 && maxDatabaseBytes >= maxCollectionBytes * 2L)
        require(operationTimeoutMs in 100..120_000)
    }
}
data class VectorDatabaseInfo(val databaseId: String, val schemaVersion: Int, val collections: Int, val fileBytes: Long, val maxDatabaseBytes: Long)
data class VectorCollectionInfo(val collectionId: String, val metadata: RagIndexMetadata)

/**
 * Embedded Android SQLite, AES-GCM payloads and Keystore key; never installs a server or extension.
 * One cooperating SDK manager owns a database lease at a time. Close handles before re-opening.
 */
class AndroidVectorDatabase private constructor(
    val databaseId: String, private val file: File, private val db: SQLiteDatabase,
    private val leaseFile: RandomAccessFile, private val lease: FileLock,
    private val stores: AndroidSecureStores, private val access: VectorDatabaseAccess,
    val limits: VectorDatabaseLimits, private val catalog: EncryptedBlobStore
) {
    private val lock = Mutex()
    private val closed = AtomicBoolean(false)
    private val closeCompletion = CompletableDeferred<Unit>()
    private val operationJob = ThreadLocal<Job?>()
    companion object {
        suspend fun install(context: Context, databaseId: String, access: VectorDatabaseAccess, limits: VectorDatabaseLimits = VectorDatabaseLimits()): AndroidVectorDatabase =
            connect(context, databaseId, access, limits)
        suspend fun open(context: Context, databaseId: String, access: VectorDatabaseAccess): AndroidVectorDatabase = connect(context, databaseId, access, null)
        /** Recovery/removal API also works when corruption or a missing key prevents opening. */
        suspend fun uninstall(context: Context, databaseId: String, access: VectorDatabaseAccess): Unit = withContext(Dispatchers.IO) {
            validateId(databaseId); authorize(access, databaseId, null, VectorAction.UNINSTALL)
            val directory = File(context.applicationContext.noBackupFilesDir, "federis-vector")
            if (directory.exists()) {
                val lockFile = RandomAccessFile(File(directory, "$databaseId.lease"), "rw")
                val lease = try { lockFile.channel.tryLock() ?: fail(VectorReason.BUSY) } catch (_: Exception) { lockFile.close(); fail(VectorReason.BUSY) }
                try {
                    currentCoroutineContext().ensureActive()
                    withContext(NonCancellable) {
                        val file = File(directory, "$databaseId.sqlite")
                        if (file.exists() && !SQLiteDatabase.deleteDatabase(file)) fail(VectorReason.STORAGE_UNAVAILABLE)
                        AndroidSecureStores(context, "vectors").deleteKey(databaseId)
                    }
                } finally { lease.release(); lockFile.close() }
            } else AndroidSecureStores(context, "vectors").deleteKey(databaseId)
        }
        private suspend fun connect(context: Context, id: String, access: VectorDatabaseAccess, requested: VectorDatabaseLimits?): AndroidVectorDatabase {
            var acquired: AndroidVectorDatabase? = null
            try { return withTimeout(requested?.operationTimeoutMs ?: 30_000) { withContext(Dispatchers.IO) {
            validateId(id)
            authorize(access, id, null, if (requested == null) VectorAction.OPEN else VectorAction.INSTALL)
            val directory = File(context.applicationContext.noBackupFilesDir, "federis-vector")
            if (!directory.isDirectory && !directory.mkdirs()) fail(VectorReason.STORAGE_UNAVAILABLE)
            val file = File(directory, "$id.sqlite")
            val leaseFile = RandomAccessFile(File(directory, "$id.lease"), "rw")
            val lease = try { leaseFile.channel.tryLock() ?: fail(VectorReason.BUSY) } catch (_: Exception) { leaseFile.close(); fail(VectorReason.BUSY) }
            var db: SQLiteDatabase? = null
            try {
                val exists = file.exists()
                if (!exists && requested == null) fail(VectorReason.NOT_INSTALLED)
                val secure = AndroidSecureStores(context, "vectors")
                if (exists && !secure.hasKey(id)) fail(VectorReason.KEY_UNAVAILABLE)
                db = SQLiteDatabase.openOrCreateDatabase(file, null)
                db.setForeignKeyConstraintsEnabled(true)
                db.rawQuery("PRAGMA journal_mode=DELETE", null).use { cursor -> if (!cursor.moveToFirst() || cursor.getString(0) != "delete") fail(VectorReason.STORAGE_UNAVAILABLE) }
                db.execSQL("PRAGMA synchronous=FULL")
                db.rawQuery("PRAGMA busy_timeout=5000", null).use { cursor -> if (!cursor.moveToFirst() || cursor.getInt(0) != 5000) fail(VectorReason.STORAGE_UNAVAILABLE) }
                val backing = SqliteBlobStore(db, file, "catalog", 32_768)
                val encrypted = secure.encryptedBackend(id, backing, "vmeta.$id", createKey = !exists)
                val manifest: Manifest
                if (!exists) {
                    if (requested == null) fail(VectorReason.NOT_INSTALLED)
                    db.beginTransaction()
                    try {
                        db.execSQL("CREATE TABLE state (name TEXT PRIMARY KEY NOT NULL, bytes INTEGER NOT NULL CHECK(bytes>0))")
                        db.execSQL("CREATE TABLE pages (name TEXT NOT NULL, ordinal INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(name,ordinal), FOREIGN KEY(name) REFERENCES state(name) ON DELETE CASCADE)")
                        db.version = 1
                        manifest = Manifest(UUID.randomUUID().toString(), requested, linkedMapOf())
                        encrypted.transaction { before -> if (before != null) fail(VectorReason.STORAGE_INVALID); encodeManifest(manifest) to Unit }
                        currentCoroutineContext().ensureActive()
                        db.setTransactionSuccessful()
                    } finally { db.endTransaction() }
                } else {
                    if (db.version != 1) fail(VectorReason.SCHEMA_UNSUPPORTED)
                    manifest = encrypted.transaction { bytes -> null to decodeManifest(bytes ?: fail(VectorReason.STORAGE_INVALID)) }
                    if (requested != null && requested != manifest.limits) fail(VectorReason.LIMIT_EXCEEDED)
                }
                val pageSize = db.pageSize
                if (pageSize !in 512..65_536 || pageSize and (pageSize - 1) != 0L) fail(VectorReason.STORAGE_INVALID)
                val ceiling = ((manifest.limits.maxDatabaseBytes + pageSize - 1) / pageSize) * pageSize
                if (db.setMaximumSize(manifest.limits.maxDatabaseBytes) > ceiling || file.length() > ceiling) fail(VectorReason.LIMIT_EXCEEDED)
                currentCoroutineContext().ensureActive()
                authorize(access, id, null, if (requested == null) VectorAction.OPEN else VectorAction.INSTALL)
                AndroidVectorDatabase(id, file, db, leaseFile, lease, secure, access, manifest.limits, encrypted).also { acquired = it }
            } catch (e: Exception) {
                db?.close(); lease.release(); leaseFile.close()
                if (e is CancellationException || e is VectorDatabaseException || e is RagException) throw e
                fail(VectorReason.STORAGE_UNAVAILABLE)
            }
            } } } catch (e: CancellationException) {
                acquired?.let { withContext(NonCancellable) { it.close() } }
                throw e
            }
        }
    }
    suspend fun listCollections(): List<String> = run(VectorAction.LIST) { manifest().entries.keys.sorted() }
    suspend fun inspect(): VectorDatabaseInfo = run(VectorAction.INSPECT) {
        VectorDatabaseInfo(databaseId, db.version, manifest().entries.size, file.length(), limits.maxDatabaseBytes)
    }
    suspend fun createCollection(id: String, identity: RagIndexIdentity, storageLimits: RagStorageLimits = RagStorageLimits()): LocalVectorCollection = run(VectorAction.CREATE_COLLECTION, id) {
        validateId(id)
        val before = manifest()
        if (id in before.entries) fail(VectorReason.COLLECTION_EXISTS)
        if (before.entries.size >= limits.maxCollections || storageLimits.maxBytes + 2048 > limits.maxCollectionBytes) fail(VectorReason.LIMIT_EXCEEDED)
        val generation = UUID.randomUUID().toString()
        val encrypted = collectionStorage(id, generation, before.generation, requireLive = false)
        val next = before.copy(entries = LinkedHashMap(before.entries).apply { put(id, generation) })
        val job = currentCoroutineContext()[Job]!!
        val delegate = transaction {
            job.ensureActive()
            val store = EncryptedRagIndexStore.create(encrypted, identity, storageLimits, limits.maxCollectionBytes)
            catalog.transaction { bytes -> if (decodeManifest(bytes ?: fail(VectorReason.STORAGE_INVALID)) != before) fail(VectorReason.BUSY); encodeManifest(next) to Unit }
            job.ensureActive()
            store
        }
        LocalVectorCollection(this, id, generation, delegate)
    }
    suspend fun openCollection(id: String, identity: RagIndexIdentity): LocalVectorCollection = run(VectorAction.READ_COLLECTION, id) {
        validateId(id); val manifest = manifest()
        val generation = manifest.entries[id] ?: fail(VectorReason.COLLECTION_NOT_FOUND)
        val encrypted = collectionStorage(id, generation, manifest.generation)
        LocalVectorCollection(this, id, generation, EncryptedRagIndexStore.open(encrypted, identity, limits.maxCollectionBytes))
    }
    suspend fun inspectCollection(id: String): VectorCollectionInfo = run(VectorAction.READ_COLLECTION, id) {
        validateId(id); val manifest = manifest(); val generation = manifest.entries[id] ?: fail(VectorReason.COLLECTION_NOT_FOUND)
        VectorCollectionInfo(id, EncryptedRagIndexStore.inspect(collectionStorage(id, generation, manifest.generation), limits.maxCollectionBytes))
    }
    suspend fun deleteCollection(id: String) = run(VectorAction.DELETE_COLLECTION, id) {
        validateId(id); val before = manifest(); if (id !in before.entries) fail(VectorReason.COLLECTION_NOT_FOUND)
        val next = before.copy(entries = LinkedHashMap(before.entries).apply { remove(id) })
        val job = currentCoroutineContext()[Job]!!
        transaction {
            db.delete("state", "name=?", arrayOf(rowName(id)))
            catalog.transaction { bytes -> if (decodeManifest(bytes ?: fail(VectorReason.STORAGE_INVALID)) != before) fail(VectorReason.BUSY); encodeManifest(next) to Unit }
            job.ensureActive()
        }
    }
    /** Checks SQLite structure and decrypts/validates every collection; never resets corrupt data. */
    suspend fun checkIntegrity() = run(VectorAction.INSPECT) {
        db.rawQuery("PRAGMA quick_check", null).use { cursor -> if (!cursor.moveToFirst() || cursor.getString(0) != "ok" || cursor.moveToNext()) fail(VectorReason.STORAGE_INVALID) }
        val metadata = manifest()
        for ((id, generation) in metadata.entries) {
            authorize(access, databaseId, id, VectorAction.READ_COLLECTION)
            currentCoroutineContext().ensureActive()
            EncryptedRagIndexStore.inspect(collectionStorage(id, generation, metadata.generation), limits.maxCollectionBytes)
        }
    }
    /** Reclaims freed SQLite pages. Payloads remain encrypted during compaction. */
    suspend fun compact() = run(VectorAction.COMPACT) {
        if (file.parentFile!!.usableSpace < file.length() * 2 + 1_048_576) fail(VectorReason.LIMIT_EXCEEDED)
        db.execSQL("VACUUM")
    }
    /** Explicit data removal plus key deletion. A close alone preserves all data. */
    suspend fun uninstall() = run(VectorAction.UNINSTALL) {
        closed.set(true)
        withContext(NonCancellable) {
            try {
                db.close()
                if (!SQLiteDatabase.deleteDatabase(file)) fail(VectorReason.STORAGE_UNAVAILABLE)
                stores.deleteKey(databaseId)
            } finally { try { releaseLease() } finally { closeCompletion.complete(Unit) } }
        }
    }
    suspend fun close() {
        if (!closed.compareAndSet(false, true)) { closeCompletion.await(); return }
        withContext(NonCancellable + Dispatchers.IO) { lock.withLock {
            try { db.close() } finally { try { releaseLease() } finally { closeCompletion.complete(Unit) } }
        } }
    }
    internal suspend fun <T> collectionOperation(id: String, generation: String, action: VectorAction, operation: suspend () -> T): T = run(action, id) {
        if (manifest().entries[id] != generation) fail(VectorReason.COLLECTION_NOT_FOUND)
        operation()
    }
    private suspend fun <T> run(action: VectorAction, id: String? = null, operation: suspend () -> T): T = withTimeout(limits.operationTimeoutMs) {
        val job = currentCoroutineContext()[Job]!!
        withContext(Dispatchers.IO + operationJob.asContextElement(job)) {
            lock.withLock {
                if (closed.get()) fail(VectorReason.CLOSED)
                authorize(access, databaseId, id, action)
                currentCoroutineContext().ensureActive()
                try {
                    val result = operation()
                    currentCoroutineContext().ensureActive()
                    if (action != VectorAction.UNINSTALL) authorize(access, databaseId, id, action)
                    // Uninstall intentionally closes this manager before returning.
                    if (closed.get() && action != VectorAction.UNINSTALL) fail(VectorReason.CLOSED)
                    result
                } catch (e: CancellationException) { throw e }
                catch (e: VectorDatabaseException) { throw e }
                catch (e: RagException) { throw e }
                catch (_: Exception) { fail(VectorReason.STORAGE_UNAVAILABLE) }
            }
        }
    }
    private fun manifest(): Manifest = try { catalog.transaction { bytes -> null to decodeManifest(bytes ?: fail(VectorReason.STORAGE_INVALID)) } }
    catch (e: VectorDatabaseException) { throw e } catch (_: Exception) { fail(VectorReason.STORAGE_INVALID) }
    private suspend fun collectionStorage(id: String, generation: String, databaseGeneration: String, requireLive: Boolean = true): EncryptedBlobStore {
        val backing = SqliteBlobStore(db, file, rowName(id), limits.maxCollectionBytes + 29, cancellationCheck = { operationJob.get()?.ensureActive() }) {
            if (requireLive && manifest().entries[id] != generation) fail(VectorReason.COLLECTION_NOT_FOUND)
        }
        val binding = "vc." + hash("$databaseGeneration:$id:$generation")
        return stores.encryptedBackend(databaseId, backing, binding, createKey = false)
    }
    private fun <T> transaction(operation: () -> T): T {
        db.beginTransaction()
        try { val result = operation(); db.setTransactionSuccessful(); return result } finally { db.endTransaction() }
    }
    private fun releaseLease() { try { if (lease.isValid) lease.release() } finally { leaseFile.close() } }
}

/** Persistent RAG port plus source-only exact cosine search; a handle cannot recreate a deleted collection. */
class LocalVectorCollection internal constructor(private val owner: AndroidVectorDatabase, val collectionId: String, private val generation: String,
                                                private val store: EncryptedRagIndexStore) : RagIndexStore {
    override val identity: RagIndexIdentity get() = store.identity
    override val storageLimits: RagStorageLimits get() = store.storageLimits
    private val closed = AtomicBoolean(false)
    override suspend fun snapshot() = execute(VectorAction.READ_COLLECTION) { store.snapshot() }
    override suspend fun replace(documentId: String, chunks: List<RagStoredChunk>, expectedRevision: Long) = execute(VectorAction.WRITE_COLLECTION) { store.replace(documentId, chunks, expectedRevision) }
    override suspend fun remove(documentId: String, expectedRevision: Long) = execute(VectorAction.WRITE_COLLECTION) { store.remove(documentId, expectedRevision) }
    override suspend fun clear(expectedRevision: Long) = execute(VectorAction.WRITE_COLLECTION) { store.clear(expectedRevision) }
    override suspend fun close() { closed.set(true); store.close() }
    suspend fun search(vector: DoubleArray, topK: Int, minimumSimilarity: Double, access: DocumentAccess): List<RagSource> {
        require(vector.size == identity.dimensions && topK in 1..16 && minimumSimilarity.isFinite() && minimumSimilarity in -1.0..1.0)
        val owned = vector.copyOf(); require(owned.all { it.isFinite() }); var norm = 0.0; for (value in owned) norm += value * value
        require(norm.isFinite() && norm > 0); val divisor = sqrt(norm); for (i in owned.indices) owned[i] /= divisor
        return execute(VectorAction.READ_COLLECTION) {
            val snapshot = store.snapshot(); val hits = mutableListOf<RagSource>()
            for ((id, records) in snapshot.documents) {
                val allowed = try { access.authorize(id, DocumentAction.READ) } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
                if (!allowed) throw RagException(RagReason.ACCESS_DENIED)
                for (record in records) { currentCoroutineContext().ensureActive(); val score = record.cosine(owned); if (score >= minimumSimilarity) hits += RagSource(id, record.ordinal, score) }
            }
            val result = hits.sortedWith(compareByDescending<RagSource> { it.similarity }.thenBy { it.documentId }.thenBy { it.chunkIndex }).take(topK)
            for (id in result.map { it.documentId }.distinct()) {
                val allowed = try { access.authorize(id, DocumentAction.READ) } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
                if (!allowed) throw RagException(RagReason.ACCESS_DENIED)
            }
            result
        }
    }
    private suspend fun <T> execute(action: VectorAction, operation: suspend () -> T): T {
        if (closed.get()) throw RagException(RagReason.CLOSED)
        return owner.collectionOperation(collectionId, generation, action) { if (closed.get()) throw RagException(RagReason.CLOSED); operation() }
    }
}

/** Small SQLite pages avoid Android CursorWindow limits on multi-megabyte encrypted collections. */
private class SqliteBlobStore(private val db: SQLiteDatabase, private val file: File, private val name: String, private val max: Int,
                              private val cancellationCheck: () -> Unit = {}, private val precondition: () -> Unit = {}) : AtomicBlobStore {
    override fun <T> transaction(operation: (ByteArray?) -> Pair<ByteArray?, T>): T {
        cancellationCheck()
        val ownTransaction = !db.inTransaction()
        if (ownTransaction) db.beginTransaction()
        try {
            precondition()
            val before = read()
            val (after, result) = operation(before)
            cancellationCheck()
            if (after != null && (before == null || !after.contentEquals(before))) {
                if (after.size !in 1..max || file.parentFile!!.usableSpace < after.size * 2L + 1_048_576) fail(VectorReason.LIMIT_EXCEEDED)
                db.insertWithOnConflict("state", null, ContentValues().apply { put("name", name); put("bytes", after.size) }, SQLiteDatabase.CONFLICT_REPLACE).also { if (it < 0) fail(VectorReason.STORAGE_UNAVAILABLE) }
                db.delete("pages", "name=?", arrayOf(name))
                var offset = 0; var ordinal = 0
                while (offset < after.size) {
                    cancellationCheck()
                    val end = minOf(offset + 65_536, after.size)
                    db.insertOrThrow("pages", null, ContentValues().apply { put("name", name); put("ordinal", ordinal++); put("payload", after.copyOfRange(offset, end)) })
                    offset = end
                }
                if (read()?.contentEquals(after) != true) fail(VectorReason.STORAGE_INVALID)
            }
            cancellationCheck()
            if (ownTransaction) db.setTransactionSuccessful()
            return result
        } finally { if (ownTransaction) db.endTransaction() }
    }
    private fun read(): ByteArray? {
        val size = db.query("state", arrayOf("bytes"), "name=?", arrayOf(name), null, null, null).use { if (it.moveToFirst()) it.getInt(0) else return null }
        if (size !in 1..max) fail(VectorReason.STORAGE_INVALID)
        val bytes = ByteArray(size); var offset = 0; var ordinal = 0
        db.query("pages", arrayOf("ordinal", "payload"), "name=?", arrayOf(name), null, null, "ordinal ASC").use { cursor ->
            while (cursor.moveToNext()) {
                cancellationCheck()
                if (cursor.getInt(0) != ordinal++) fail(VectorReason.STORAGE_INVALID)
                val page = cursor.getBlob(1)
                if (page.size != minOf(65_536, size - offset) || page.isEmpty()) fail(VectorReason.STORAGE_INVALID)
                page.copyInto(bytes, offset); offset += page.size
            }
        }
        if (offset != size) fail(VectorReason.STORAGE_INVALID)
        return bytes
    }
}
private data class Manifest(val generation: String, val limits: VectorDatabaseLimits, val entries: LinkedHashMap<String, String>)
private fun encodeManifest(manifest: Manifest): ByteArray = ByteArrayOutputStream().also { bytes ->
    DataOutputStream(bytes).use { out ->
        out.writeInt(0x46564D31); out.writeUTF(manifest.generation)
        out.writeInt(manifest.limits.maxCollections); out.writeInt(manifest.limits.maxCollectionBytes); out.writeLong(manifest.limits.maxDatabaseBytes); out.writeLong(manifest.limits.operationTimeoutMs)
        out.writeInt(manifest.entries.size); for ((id, generation) in manifest.entries.toSortedMap()) { out.writeUTF(id); out.writeUTF(generation) }
    }
}.toByteArray()
private fun decodeManifest(bytes: ByteArray): Manifest = try {
    if (bytes.size > 32_739) fail(VectorReason.STORAGE_INVALID)
    DataInputStream(ByteArrayInputStream(bytes)).use { input ->
        if (input.readInt() != 0x46564D31) fail(VectorReason.SCHEMA_UNSUPPORTED)
        val generation = input.readUTF(); UUID.fromString(generation)
        val limits = VectorDatabaseLimits(input.readInt(), input.readInt(), input.readLong(), input.readLong())
        val count = input.readInt(); if (count !in 0..limits.maxCollections) fail(VectorReason.STORAGE_INVALID)
        val entries = linkedMapOf<String, String>()
        repeat(count) { val id = input.readUTF(); validateId(id); val value = input.readUTF(); UUID.fromString(value); if (entries.put(id, value) != null) fail(VectorReason.STORAGE_INVALID) }
        if (input.available() != 0) fail(VectorReason.STORAGE_INVALID)
        Manifest(generation, limits, entries)
    }
} catch (e: VectorDatabaseException) { throw e } catch (_: Exception) { fail(VectorReason.STORAGE_INVALID) }
private fun rowName(id: String) = "c." + hash(id)
private fun hash(value: String) = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
private fun validateId(id: String) { require(id.matches(Regex("[A-Za-z0-9_-]{1,32}"))) }
private suspend fun authorize(access: VectorDatabaseAccess, id: String, collection: String?, action: VectorAction) {
    val allowed = try { access.authorize(id, collection, action) } catch (e: CancellationException) { throw e } catch (_: Exception) { false }
    if (!allowed) fail(VectorReason.ACCESS_DENIED)
}
private fun fail(reason: VectorReason): Nothing = throw VectorDatabaseException(reason)
