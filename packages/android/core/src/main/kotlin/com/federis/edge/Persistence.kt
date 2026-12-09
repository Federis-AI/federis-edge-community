package com.federis.edge

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.*
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.util.UUID

/** A transaction holds a cross-instance lock through read, transform, fsync and atomic replacement. */
interface AtomicBlobStore {
    fun <T> transaction(operation: (ByteArray?) -> Pair<ByteArray?, T>): T
}
/** JVM filesystem implementation, for desktop hosts and integration tests; Android uses AtomicFile. */
class FileAtomicBlobStore(private val directory: File, private val name: String, private val maxBytes: Int = 2_097_152) : AtomicBlobStore {
    init { require(name != "." && name != ".." && name.matches(Regex("[A-Za-z0-9_.-]{1,80}")) && maxBytes in 1..4_194_304) }
    override fun <T> transaction(operation: (ByteArray?) -> Pair<ByteArray?, T>): T = synchronized(globalLock) {
        if (!directory.isDirectory && !directory.mkdirs()) throw IOException("Storage unavailable")
        FileChannel.open(File(directory, "$name.lock").toPath(), StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { lockFile ->
            lockFile.lock().use {
                val target = File(directory, name)
                val before = readBounded(target)
                val (after, result) = operation(before)
                if (after != null && (before == null || !after.contentEquals(before))) {
                    if (after.size > maxBytes) throw IOException("Storage bound exceeded")
                    val temporary = Files.createTempFile(directory.toPath(), "$name-", ".tmp")
                    try {
                        FileOutputStream(temporary.toFile()).use { stream -> stream.write(after); stream.fd.sync() }
                        Files.move(temporary, target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                        FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { it.force(true) }
                    } finally { Files.deleteIfExists(temporary) }
                }
                result
            }
        }
    }
    private fun readBounded(target: File): ByteArray? {
        val path = target.toPath()
        val attributes = try {
            Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (_: NoSuchFileException) {
            return null
        }
        if (!attributes.isRegularFile || attributes.size() > maxBytes) throw IOException("Invalid storage file")
        return Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
            val output = ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            while (true) {
                val count = input.read(chunk)
                if (count == -1) break
                if (count > maxBytes - output.size()) throw IOException("Storage bound exceeded")
                output.write(chunk, 0, count)
            }
            output.toByteArray()
        }
    }
    companion object { private val globalLock = Any() }
}
/** AES-GCM authenticated encryption, bound to a namespace so ciphertext cannot be swapped between stores. */
class EncryptedBlobStore(private val backing: AtomicBlobStore, private val key: SecretKey, namespace: String) : AtomicBlobStore {
    private val aad = ("FederisEdge-v1:" + namespace).toByteArray(Charsets.UTF_8)
    private val random = SecureRandom()
    init { require(namespace.matches(Regex("[A-Za-z0-9_.-]{1,80}"))) }
    override fun <T> transaction(operation: (ByteArray?) -> Pair<ByteArray?, T>): T = backing.transaction { ciphertext ->
        val plaintext = ciphertext?.let(::decrypt)
        val (updated, result) = operation(plaintext)
        val next = if (updated == null || (plaintext != null && updated.contentEquals(plaintext))) ciphertext else encrypt(updated)
        next to result
    }
    private fun encrypt(bytes: ByteArray): ByteArray {
        // Android Keystore requires the cipher to generate the IV itself.
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, random)
        cipher.updateAAD(aad)
        val iv = cipher.iv
        if (iv.size != 12) throw IOException("Unsupported nonce")
        return byteArrayOf(1) + iv + cipher.doFinal(bytes)
    }
    private fun decrypt(bytes: ByteArray): ByteArray {
        if (bytes.size < 29 || bytes[0] != 1.toByte()) throw IOException("Invalid encrypted state")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes.copyOfRange(1, 13)))
        cipher.updateAAD(aad)
        return cipher.doFinal(bytes, 13, bytes.size - 13)
    }
}

class EncryptedAuditStore(
    private val storage: EncryptedBlobStore,
    private val maxEvents: Int = 1024,
    private val maxEncodedBytes: Int = 1_048_576
) : AuditStore {
    @Volatile private var closed = false
    init { require(maxEvents in 1..10_000 && maxEncodedBytes in 1024..2_097_000) }
    override suspend fun append(event: AuditEvent) = withContext(Dispatchers.IO) {
        if (closed) deny(Reason.AUDIT_UNAVAILABLE)
        try {
            storage.transaction { bytes ->
                if (closed) deny(Reason.AUDIT_UNAVAILABLE)
                val events = decode(bytes)
                if (events.size >= maxEvents) deny(Reason.AUDIT_UNAVAILABLE)
                validateEvent(event)
                val encoded = encode(events + event)
                if (encoded.size > maxEncodedBytes) deny(Reason.AUDIT_UNAVAILABLE)
                encoded to Unit
            }
        } catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
    }
    override suspend fun export(consent: Boolean): List<AuditEvent> = withContext(Dispatchers.IO) {
        if (!consent) deny(Reason.POLICY_DENIED)
        if (closed) deny(Reason.AUDIT_UNAVAILABLE)
        try { storage.transaction { it to decode(it).toList() } } catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
    }
    /** Explicit metadata retention; no silent drop when full. Cutoff is exclusive. */
    suspend fun pruneBefore(timestampMillis: Long, consent: Boolean): Int = withContext(Dispatchers.IO) {
        if (!consent) deny(Reason.POLICY_DENIED)
        if (closed || timestampMillis < 0) deny(Reason.AUDIT_UNAVAILABLE)
        try {
            storage.transaction { bytes ->
                val all = decode(bytes); val retained = all.filter { it.timestampMillis >= timestampMillis }
                encode(retained) to (all.size - retained.size)
            }
        } catch (_: Exception) { deny(Reason.AUDIT_UNAVAILABLE) }
    }
    override suspend fun close() { closed = true }
    // Retain the previously compiler-exposed accessor for Java binary compatibility.
    private fun validateEvent(event: AuditEvent) = validateAuditMetadata(event)
    private fun encode(events: List<AuditEvent>): ByteArray = encodeBinary { out ->
        out.writeInt(0x46454131); out.writeInt(events.size)
        events.forEach { writeAuditEvent(out, it) }
    }
    private fun decode(bytes: ByteArray?): List<AuditEvent> {
        if (bytes == null) return emptyList()
        if (bytes.size > maxEncodedBytes) throw IOException("Audit bound exceeded")
        return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            if (input.readInt() != 0x46454131) throw IOException("Invalid audit format")
            val count = input.readInt(); if (count !in 0..maxEvents) throw IOException("Invalid audit count")
            val events = List(count) { readAuditEvent(input) }
            if (input.available() != 0) throw IOException("Invalid audit tail")
            events
        }
    }
}

/** Shared, bounded metadata contract: wire export and existing encrypted store use the same fields. */
internal fun validateAuditMetadata(event: AuditEvent) {
    val validDecision = when (event.stage) {
        "preflight", "terminal" -> event.reason == "ALLOWED" || Reason.entries.any { it.name == event.reason }
        "tool-preflight" -> event.reason == "AUTHORIZED"
        "tool-terminal" -> event.reason in setOf("COMPLETED", "FAILED", "CANCELLED")
        else -> false
    }
    if (event.policyRevision <= 0 || !validId(event.providerId) || !validId(event.modelId) || !validDecision ||
        event.timestampMillis < 0 || event.elapsedMillis < 0) throw IOException("Invalid metadata")
}
internal fun writeAuditEvent(out: DataOutputStream, event: AuditEvent) {
    validateAuditMetadata(event)
    out.writeLong(event.requestId.mostSignificantBits); out.writeLong(event.requestId.leastSignificantBits)
    out.writeLong(event.policyRevision); out.writeUTF(event.providerId); out.writeUTF(event.modelId)
    out.writeUTF(event.stage); out.writeUTF(event.reason); out.writeLong(event.timestampMillis); out.writeLong(event.elapsedMillis)
}
internal fun readAuditEvent(input: DataInputStream) =
    AuditEvent(UUID(input.readLong(), input.readLong()), input.readLong(), input.readUTF(), input.readUTF(), input.readUTF(), input.readUTF(), input.readLong(), input.readLong()).also(::validateAuditMetadata)
internal fun encodeBinary(block: (DataOutputStream) -> Unit): ByteArray {
    val bytes = ByteArrayOutputStream()
    DataOutputStream(bytes).use(block)
    return bytes.toByteArray()
}
internal fun validId(value: String): Boolean = value.matches(Regex("[A-Za-z][A-Za-z0-9_.-]{0,63}"))
