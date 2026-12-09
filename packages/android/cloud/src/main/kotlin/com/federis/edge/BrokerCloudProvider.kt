package com.federis.edge.cloud

import com.federis.edge.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible
import java.io.*
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import javax.net.ssl.HttpsURLConnection

/** Production credentials come from a host token broker, never from an SDK constant or app bundle. */
class ScopedCredential(val token: String, val providerId: String, val expiresAtMillis: Long) {
    override fun toString() = "ScopedCredential(redacted)"
}
fun interface CredentialResolver { suspend fun resolve(providerId: String): ScopedCredential }
fun interface BrokerTransport {
    suspend fun post(endpoint: String, body: ByteArray, credential: ScopedCredential, timeoutMs: Long, maxResponseBytes: Int): ByteArray
}
/** Exact endpoint, default TLS verification, redirects disabled, bounded I/O, and no replay loop. */
class HttpsBrokerTransport : BrokerTransport {
    override suspend fun post(endpoint: String, body: ByteArray, credential: ScopedCredential, timeoutMs: Long, maxResponseBytes: Int): ByteArray = runInterruptible(Dispatchers.IO) {
        val uri = URI(endpoint)
        if (uri.scheme != "https" || uri.host.isNullOrBlank() || uri.userInfo != null || uri.query != null || uri.fragment != null || (uri.port != -1 && uri.port !in 1..65535)) throw EdgeException(Reason.NETWORK_FORBIDDEN)
        if (timeoutMs !in 1..300_000 || body.size > 1_050_000 || maxResponseBytes !in 1..1_050_000) throw EdgeException(Reason.RESOURCE_LIMIT)
        val connection = uri.toURL().openConnection() as HttpsURLConnection
        try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = timeoutMs.toInt(); connection.readTimeout = timeoutMs.toInt()
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(body.size)
            connection.setRequestProperty("Content-Type", "application/vnd.federis.edge-broker-v1")
            connection.setRequestProperty("Accept", "application/vnd.federis.edge-broker-v1")
            connection.setRequestProperty("Authorization", "Bearer " + credential.token)
            connection.outputStream.use { it.write(body) }
            if (connection.responseCode != 200 || connection.contentType?.substringBefore(';') != "application/vnd.federis.edge-broker-v1") throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
            if (connection.contentLengthLong > maxResponseBytes) throw EdgeException(Reason.RESOURCE_LIMIT)
            connection.inputStream.use { input ->
                val bytes = ByteArrayOutputStream(); val chunk = ByteArray(4096)
                while (true) {
                    if (Thread.currentThread().isInterrupted) throw InterruptedIOException()
                    val count = input.read(chunk); if (count == -1) break
                    if (count > maxResponseBytes - bytes.size()) throw EdgeException(Reason.RESOURCE_LIMIT)
                    bytes.write(chunk, 0, count)
                }
                bytes.toByteArray()
            }
        } catch (_: java.net.SocketTimeoutException) { throw EdgeException(Reason.DEADLINE_EXCEEDED) }
        finally { connection.disconnect() }
    }
}

/** Optional, separately packaged backend adapter. The backend implements the documented v1 wire protocol. */
class BrokerCloudProvider(
    id: String, modelId: String, endpoint: String,
    private val credentials: CredentialResolver,
    private val transport: BrokerTransport = HttpsBrokerTransport(),
    private val clock: EdgeClock = SystemEdgeClock
) : ModelProvider {
    override val descriptor = ProviderDescriptor(id, modelId, ProviderKind.CLOUD, endpoint)
    init {
        val uri = URI(endpoint)
        require(uri.scheme == "https" && !uri.host.isNullOrBlank() && uri.userInfo == null && uri.fragment == null && uri.query == null && (uri.port == -1 || uri.port in 1..65535))
    }
    override suspend fun execute(invocation: AuthorizedInvocation, output: OutputSink): ProviderReceipt {
        if (invocation.route.providerId != descriptor.id || invocation.route.modelId != descriptor.modelId || invocation.route.kind != ProviderKind.CLOUD || invocation.route.endpoint != descriptor.endpoint) throw EdgeException(Reason.POLICY_DENIED)
        val credential = credentials.resolve(descriptor.id)
        val now = clock.wallMillis()
        if (credential.providerId != descriptor.id || credential.expiresAtMillis <= now || credential.expiresAtMillis - now > 300_000 ||
            credential.token.length !in 1..4096 || credential.token.any { it.code !in 33..126 }) throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
        currentCoroutineContext().ensureActive()
        val body = BrokerCodec.request(invocation)
        val bytes = transport.post(descriptor.endpoint!!, body, credential, invocation.limits.timeoutMs, invocation.limits.maxOutputBytes + 256)
        currentCoroutineContext().ensureActive()
        val decoded = BrokerCodec.response(bytes, invocation.limits)
        if (decoded.first.providerId != descriptor.id || decoded.first.modelId != descriptor.modelId) throw EdgeException(Reason.POLICY_DENIED)
        output.append(decoded.second)
        return decoded.first
    }
}
object BrokerCodec {
    fun request(invocation: AuthorizedInvocation): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeInt(0x46454231); out.writeUTF(invocation.requestId.toString()); out.writeUTF(invocation.route.modelId)
            out.writeInt(invocation.limits.maxOutputTokens); out.writeInt(invocation.limits.maxOutputBytes)
            val prompt = invocation.input.toByteArray(Charsets.UTF_8)
            if (prompt.size > invocation.limits.maxInputBytes) throw EdgeException(Reason.RESOURCE_LIMIT)
            out.writeInt(prompt.size); out.write(prompt)
        }
        return bytes.toByteArray()
    }
    fun response(bytes: ByteArray, limits: Limits): Pair<ProviderReceipt, String> {
        if (bytes.size > limits.maxOutputBytes + 256) throw EdgeException(Reason.RESOURCE_LIMIT)
        try {
            return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
                if (input.readInt() != 0x46454231) throw EdgeException(Reason.PROVIDER_UNAVAILABLE)
                val provider = input.readUTF(); val model = input.readUTF(); val tokens = input.readInt(); val size = input.readInt()
                if (tokens !in 0..limits.maxOutputTokens || size !in 0..limits.maxOutputBytes || size != input.available()) throw EdgeException(Reason.RESOURCE_LIMIT)
                val text = ByteArray(size); input.readFully(text)
                val decoder = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                ProviderReceipt(provider, model, tokens) to decoder.decode(ByteBuffer.wrap(text)).toString()
            }
        } catch (e: EdgeException) { throw e } catch (_: Exception) { throw EdgeException(Reason.PROVIDER_UNAVAILABLE) }
    }
}
