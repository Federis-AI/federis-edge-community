package com.federis.edge.catalog

import com.federis.edge.*
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/** Review binds consent to an exact publisher revision/file/license. No implicit downloads. */
data class ModelDownloadConsent(val networkAuthorized: Boolean, val licenseReviewed: Boolean,
    val repository: String, val revision: String, val sha256: String, val license: String?)
data class DownloadProgress(val completedBytes: Long, val totalBytes: Long, val resumed: Boolean)
data class DownloadedModel(val artifact: ModelArtifact, val file: File)
data class LocalModelConfiguration(val artifact: ModelArtifact, val file: File, val backend: Accelerator, val runtimeId: String)
interface ManagedLocalRuntime : LocalRuntime { suspend fun close() }
fun interface LocalModelLoader { suspend fun load(configuration: LocalModelConfiguration): ManagedLocalRuntime }
data class ConfiguredLocalModel(val configuration: LocalModelConfiguration, val provider: HostLocalProvider, val runtime: ManagedLocalRuntime)

class ModelProvisioner(
    private val directory: File, private val transport: HubTransport = HttpsHubTransport(),
    private val credentials: HubCredentials? = null, private val maxFileBytes: Long = 8L * 1024 * 1024 * 1024,
    private val maxDurationMs: Long = 86_400_000
) {
    private val lock = Mutex()
    init { require(maxFileBytes in 1..64L * 1024 * 1024 * 1024 && maxDurationMs in 1..86_400_000) }
    suspend fun downloadModel(artifact: ModelArtifact, consent: ModelDownloadConsent,
                              progress: (DownloadProgress) -> Unit = {}): DownloadedModel {
        if (!consent.networkAuthorized) fail(CatalogReason.NETWORK_NOT_AUTHORIZED)
        if (!consent.licenseReviewed || artifact.license.isNullOrBlank() || consent.repository != artifact.repository ||
            consent.revision != artifact.revision || consent.sha256 != artifact.sha256 || consent.license != artifact.license) fail(CatalogReason.LICENSE_NOT_REVIEWED)
        if (artifact.sizeBytes > maxFileBytes) fail(CatalogReason.INSUFFICIENT_STORAGE)
        return lock.withLock {
            withTimeout(maxDurationMs) {
                val context = currentCoroutineContext()
                runInterruptible(Dispatchers.IO) {
                    if (!directory.isDirectory && !directory.mkdirs()) fail(CatalogReason.INSUFFICIENT_STORAGE)
                    val target = File(directory, "${artifact.sha256}.${artifact.filename.substringAfterLast('.').lowercase()}")
                    val partial = File(directory, "${artifact.sha256}.${artifact.revision}.partial")
                    RandomAccessFile(File(directory, "${artifact.sha256}.lock"), "rw").use { lockFile ->
                        val fileLock = try { lockFile.channel.tryLock() } catch (_: java.nio.channels.OverlappingFileLockException) { null }
                        if (fileLock == null) fail(CatalogReason.DOWNLOAD_BUSY)
                        fileLock.use {
                            if (target.exists()) { verify(artifact, target, context); return@runInterruptible DownloadedModel(artifact, target) }
                            if (partial.length() > artifact.sizeBytes) { partial.delete(); fail(CatalogReason.INTEGRITY_FAILED) }
                            if (directory.usableSpace < artifact.sizeBytes - partial.length() + 64L * 1024 * 1024) fail(CatalogReason.INSUFFICIENT_STORAGE)
                            val offset = partial.length()
                            var total = offset
                            val digest = MessageDigest.getInstance("SHA-256")
                            if (offset > 0) partial.inputStream().use { source ->
                                val buffer = ByteArray(65_536)
                                while (true) { context.ensureActive(); val n = source.read(buffer); if (n < 0) break; digest.update(buffer, 0, n) }
                            }
                            if (offset < artifact.sizeBytes) {
                                val url = "https://huggingface.co/${artifact.repository.split('/').joinToString("/") { component(it) }}/resolve/${artifact.revision}/${artifact.filename.split('/').joinToString("/") { component(it) }}"
                                val headers = authHeaders(credentials) + mapOf("Accept-Encoding" to "identity") + if (offset > 0) mapOf("Range" to "bytes=$offset-") else emptyMap()
                                transport.open(url, headers).use { response ->
                                    status(response)
                                    if (offset > 0) {
                                        val match = response.header("Content-Range")?.let { Regex("bytes (\\d+)-(\\d+)/(\\d+)").matchEntire(it) }
                                        if (response.status != 206 || match == null || match.groupValues[1].toLong() != offset ||
                                            match.groupValues[2].toLong() != artifact.sizeBytes - 1 || match.groupValues[3].toLong() != artifact.sizeBytes) {
                                            partial.delete(); fail(CatalogReason.INTEGRITY_FAILED)
                                        }
                                    } else if (response.status != 200) fail(CatalogReason.INTEGRITY_FAILED)
                                    response.header("Content-Length")?.toLongOrNull()?.let {
                                        if (it != artifact.sizeBytes - offset) fail(CatalogReason.INTEGRITY_FAILED)
                                    }
                                    try {
                                        FileOutputStream(partial, offset > 0).use { sink ->
                                            val buffer = ByteArray(65_536)
                                            progress(DownloadProgress(total, artifact.sizeBytes, offset > 0))
                                            while (true) {
                                                context.ensureActive()
                                                val n = response.body.read(buffer); if (n < 0) break
                                                if (n > artifact.sizeBytes - total) fail(CatalogReason.INTEGRITY_FAILED)
                                                if (directory.usableSpace < n + 64L * 1024 * 1024) fail(CatalogReason.INSUFFICIENT_STORAGE)
                                                sink.write(buffer, 0, n); digest.update(buffer, 0, n); total += n
                                                progress(DownloadProgress(total, artifact.sizeBytes, offset > 0))
                                            }
                                            sink.fd.sync()
                                        }
                                    } catch (e: CatalogException) { partial.delete(); throw e }
                                }
                            }
                            if (total != artifact.sizeBytes) fail(CatalogReason.UNAVAILABLE) // Keep a resumable, never activated partial.
                            val hash = digest.digest().joinToString("") { "%02x".format(it) }
                            if (hash != artifact.sha256) { partial.delete(); fail(CatalogReason.INTEGRITY_FAILED) }
                            context.ensureActive()
                            Files.move(partial.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
                            verify(artifact, target, context)
                            DownloadedModel(artifact, target)
                        }
                    }
                }
            }
        }
    }
    suspend fun configureModel(downloaded: DownloadedModel, device: DeviceHardware, runtime: RuntimeSupport,
                               backend: Accelerator, loader: LocalModelLoader): ConfiguredLocalModel {
        val assessment = DeviceModelMatcher.assess(downloaded.artifact, device, runtime, backend)
        if (assessment.status == FitStatus.NEEDS_MEMORY) fail(CatalogReason.INSUFFICIENT_MEMORY)
        if (assessment.status != FitStatus.CANDIDATE) fail(CatalogReason.UNSUPPORTED_RUNTIME)
        withContext(Dispatchers.IO) { verify(downloaded.artifact, downloaded.file, currentCoroutineContext()) }
        val configuration = LocalModelConfiguration(downloaded.artifact, downloaded.file, backend, runtime.id)
        val loaded = loader.load(configuration)
        // Host owns runtime cleanup, registration and a signed model-specific route before generate.
        try {
            currentCoroutineContext().ensureActive()
            return ConfiguredLocalModel(configuration, HostLocalProvider(downloaded.artifact.identity, downloaded.artifact.identity, loaded), loaded)
        } catch (e: Throwable) { withContext(NonCancellable) { loaded.close() }; throw e }
    }
    suspend fun downloadAndConfigure(artifact: ModelArtifact, consent: ModelDownloadConsent, device: DeviceHardware,
                                     runtime: RuntimeSupport, backend: Accelerator, loader: LocalModelLoader,
                                     progress: (DownloadProgress) -> Unit = {}): ConfiguredLocalModel {
        val assessment = DeviceModelMatcher.assess(artifact, device, runtime, backend)
        if (assessment.status == FitStatus.NEEDS_MEMORY) fail(CatalogReason.INSUFFICIENT_MEMORY)
        if (assessment.status != FitStatus.CANDIDATE) fail(CatalogReason.UNSUPPORTED_RUNTIME)
        return configureModel(downloadModel(artifact, consent, progress), device, runtime, backend, loader)
    }
    suspend fun removeModel(downloaded: DownloadedModel) = lock.withLock {
        withContext(Dispatchers.IO) {
            val expected = File(directory, "${downloaded.artifact.sha256}.${downloaded.artifact.filename.substringAfterLast('.').lowercase()}").canonicalFile
            if (downloaded.file.canonicalFile != expected || !expected.delete()) fail(CatalogReason.UNAVAILABLE)
        }
    }
    private fun verify(artifact: ModelArtifact, file: File, context: kotlin.coroutines.CoroutineContext) {
        if (!file.isFile || file.length() != artifact.sizeBytes) fail(CatalogReason.INTEGRITY_FAILED)
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { source ->
            val buffer = ByteArray(65_536)
            while (true) { context.ensureActive(); val n = source.read(buffer); if (n < 0) break; digest.update(buffer, 0, n) }
        }
        if (digest.digest().joinToString("") { "%02x".format(it) } != artifact.sha256) fail(CatalogReason.INTEGRITY_FAILED)
    }
}
