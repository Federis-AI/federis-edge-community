package com.federis.edge.android

import android.content.Context
import android.os.BatteryManager
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import com.federis.edge.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class AndroidClock : EdgeClock {
    override fun wallMillis() = System.currentTimeMillis()
    override fun monotonicNanos() = SystemClock.elapsedRealtimeNanos()
}
class AndroidResourceProbe(context: Context) : ResourceProbe {
    private val battery = context.applicationContext.getSystemService(BatteryManager::class.java)
    override suspend fun current(): ResourceState {
        val runtime = Runtime.getRuntime()
        val capacity = battery?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
        if (capacity !in 0..100) throw EdgeException(Reason.RESOURCE_LIMIT)
        return ResourceState(runtime.maxMemory() - (runtime.totalMemory() - runtime.freeMemory()), capacity)
    }
}
class AndroidAtomicBlobStore(private val directory: File, private val name: String, private val maxBytes: Int = 2_097_152) : AtomicBlobStore {
    init { require(name != "." && name != ".." && name.matches(Regex("[A-Za-z0-9_.-]{1,80}")) && maxBytes in 1..4_194_304) }
    override fun <T> transaction(operation: (ByteArray?) -> Pair<ByteArray?, T>): T = synchronized(globalLock) {
        if (!directory.isDirectory && !directory.mkdirs()) throw IOException("Storage unavailable")
        val lockPath = File(directory, "$name.lock")
        requireRegularOrMissing(lockPath)
        FileChannel.open(lockPath.toPath(), StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { lock ->
            lock.lock().use {
                val file = AtomicFile(File(directory, name))
                val before = read(file)
                val (after, result) = operation(before)
                if (after != null && (before == null || !after.contentEquals(before))) {
                    if (after.size > maxBytes) throw IOException("Storage bound exceeded")
                    checkStatePaths()
                    val stream = file.startWrite()
                    try {
                        stream.write(after); stream.fd.sync(); file.finishWrite(stream)
                    } catch (failure: Exception) { file.failWrite(stream); throw failure }
                    // Durable directory metadata, then verify the committed payload before acknowledgement.
                    val fd = Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
                    try { Os.fsync(fd) } finally { Os.close(fd) }
                    if (read(file)?.contentEquals(after) != true) throw IOException("Atomic write failed")
                }
                result
            }
        }
    }
    private fun read(file: AtomicFile): ByteArray? {
        checkStatePaths()
        return try {
            file.openRead().use { stream ->
                val result = stream.readBytesBounded(maxBytes)
                result
            }
        } catch (e: java.io.FileNotFoundException) {
            if (file.baseFile.exists()) throw e else null
        }
    }
    private fun checkStatePaths() {
        requireRegularOrMissing(File(directory, name))
        requireRegularOrMissing(File(directory, "$name.new"))
        requireRegularOrMissing(File(directory, "$name.bak"))
    }
    private fun requireRegularOrMissing(file: File) {
        val attributes = try {
            Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        } catch (_: NoSuchFileException) {
            return
        }
        if (!attributes.isRegularFile) throw IOException("Invalid storage file")
    }
    private fun java.io.InputStream.readBytesBounded(limit: Int): ByteArray {
        val buffer = java.io.ByteArrayOutputStream()
        val chunk = ByteArray(4096)
        while (true) {
            val read = read(chunk); if (read == -1) break
            if (read > limit - buffer.size()) throw IOException("Storage bound exceeded")
            buffer.write(chunk, 0, read)
        }
        return buffer.toByteArray()
    }
    companion object { private val globalLock = Any() }
}
/** Stores keys in Android Keystore and data under noBackupFilesDir. Never exports key material. */
class AndroidSecureStores(context: Context, private val namespace: String) {
    private val directory = File(context.applicationContext.noBackupFilesDir, "federis-edge")
    init { require(namespace.matches(Regex("[A-Za-z0-9_.-]{1,40}"))) }
    suspend fun encryptedState(name: String, maxBytes: Int = 2_097_152): EncryptedBlobStore =
        encryptedBackend(name, AndroidAtomicBlobStore(directory, "$namespace.$name", maxBytes))
    /** Bind an optional atomic backend to the same non-exported platform key lifecycle. */
    suspend fun encryptedBackend(name: String, backing: AtomicBlobStore, binding: String = "$namespace.$name", createKey: Boolean = true): EncryptedBlobStore = withContext(Dispatchers.IO) {
        require(name.matches(Regex("[A-Za-z0-9_.-]{1,40}")))
        val alias = "federis-edge.$namespace.$name"
        val key = synchronized(keyLock) {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (store.containsAlias(alias)) store.getKey(alias, null) as SecretKey else {
                if (!createKey) throw IOException("Key unavailable")
                val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                generator.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true).build())
                generator.generateKey()
            }
        }
        EncryptedBlobStore(backing, key, binding)
    }
    suspend fun hasKey(name: String): Boolean = withContext(Dispatchers.IO) {
        require(name.matches(Regex("[A-Za-z0-9_.-]{1,40}")))
        synchronized(keyLock) { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias("federis-edge.$namespace.$name") }
    }
    /** Explicit destructive operation for host-controlled database removal, never implicit recovery. */
    suspend fun deleteKey(name: String) = withContext(Dispatchers.IO) {
        require(name.matches(Regex("[A-Za-z0-9_.-]{1,40}")))
        synchronized(keyLock) { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("federis-edge.$namespace.$name") }
    }
    suspend fun auditStore(maxEvents: Int = 1024): EncryptedAuditStore = EncryptedAuditStore(encryptedState("audit"), maxEvents)
    companion object { private val keyLock = Any() }
}

/** Complete Android factory. The host supplies pinned public keys and authenticated context/runtime adapters. */
object AndroidFederisEdge {
    /** Single-feature offline initialization. Host owns verified policy, context, guards and preloaded runtime. */
    suspend fun initializeLocal(
        context: Context, namespace: String, feature: LocalFeature, signedPolicyBytes: ByteArray,
        pinnedKeys: Map<String, java.security.PublicKey>, runtime: LocalRuntime,
        guards: Map<String, Guardrail>, contexts: ContextResolver,
        maxAuditEvents: Int = 1024
    ): FederisEdge {
        val bundle = withContext(Dispatchers.Default) { SignedPolicyBundleCodec.decode(signedPolicyBytes) }
        return initialize(context, namespace, feature.configuration(), bundle, pinnedKeys,
            feature.providers(runtime), guards, contexts, maxAuditEvents)
    }

    suspend fun initialize(
        context: Context,
        namespace: String,
        config: EdgeConfig,
        bundle: SignedPolicyBundle,
        pinnedKeys: Map<String, java.security.PublicKey>,
        providers: Map<String, ModelProvider>,
        guards: Map<String, Guardrail>,
        contexts: ContextResolver,
        maxAuditEvents: Int = 1024
    ): FederisEdge = initializeWithResources(context, namespace, config, bundle, pinnedKeys,
        providers, guards, contexts, AndroidRuntimeResourceProbe(context), maxAuditEvents)

    /** Explicit pressure budget/accelerator telemetry injection without weakening signed limits. */
    suspend fun initializeWithResources(
        context: Context, namespace: String, config: EdgeConfig, bundle: SignedPolicyBundle,
        pinnedKeys: Map<String, java.security.PublicKey>, providers: Map<String, ModelProvider>,
        guards: Map<String, Guardrail>, contexts: ContextResolver, resources: ResourceProbe,
        maxAuditEvents: Int = 1024
    ): FederisEdge {
        val stores = try { AndroidSecureStores(context, namespace) } catch (_: Exception) { throw EdgeException(Reason.CONFIG_INVALID) }
        val state = try { stores.encryptedState("policy") } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (_: Exception) { throw EdgeException(Reason.POLICY_INVALID) }
        val audit = try { stores.auditStore(maxAuditEvents) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (_: Exception) { throw EdgeException(Reason.AUDIT_UNAVAILABLE) }
        try {
            val clock = AndroidClock()
            val verifier = SignedPolicyVerifier(pinnedKeys, state, clock)
            return FederisEdge.initialize(config, bundle, verifier, providers, guards, contexts, resources, audit, clock)
        } catch (e: kotlinx.coroutines.CancellationException) { audit.close(); throw e }
        catch (e: EdgeException) { audit.close(); throw e }
        catch (_: Exception) { audit.close(); throw EdgeException(Reason.CONFIG_INVALID) }
    }
}
