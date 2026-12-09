package com.federis.edge.catalog

import java.io.Closeable
import java.io.InputStream
import java.net.URI
import javax.net.ssl.HttpsURLConnection

interface HubResponse : Closeable { val status: Int; val body: InputStream; fun header(name: String): String? }
fun interface HubTransport { fun open(url: String, headers: Map<String, String>): HubResponse }
fun interface HubCredentials { fun token(): String? }
/** Default TLS, fixed hosts, bounded redirects; bearer credentials never forwarded to CDN hosts. */
class HttpsHubTransport : HubTransport {
    override fun open(url: String, headers: Map<String, String>): HubResponse {
        var current = url
        repeat(6) {
            val uri = URI(current)
            if (!trustedHubUrl(current)) fail(CatalogReason.NETWORK_NOT_AUTHORIZED)
            val connection = uri.toURL().openConnection() as HttpsURLConnection
            try {
                connection.requestMethod = "GET"; connection.instanceFollowRedirects = false
                connection.connectTimeout = 15_000; connection.readTimeout = 30_000
                connection.useCaches = false
                headers.forEach { (key, value) -> if (!key.equals("Authorization", true) || uri.host == "huggingface.co") connection.setRequestProperty(key, value) }
                val status = connection.responseCode
                if (status in listOf(301, 302, 303, 307, 308)) {
                    val next = connection.getHeaderField("Location") ?: fail(CatalogReason.UNAVAILABLE)
                    current = uri.resolve(next).toString(); connection.disconnect()
                } else {
                    val source = if (status in 200..299) connection.inputStream else java.io.ByteArrayInputStream(byteArrayOf())
                    return object : HubResponse {
                        override val status = status
                        override val body = source
                        override fun header(name: String) = connection.getHeaderField(name)
                        override fun close() { try { source.close() } finally { connection.disconnect() } }
                    }
                }
            } catch (e: CatalogException) { connection.disconnect(); throw e }
            catch (_: Exception) { connection.disconnect(); fail(CatalogReason.UNAVAILABLE) }
        }
        fail(CatalogReason.NETWORK_NOT_AUTHORIZED)
    }
}
internal fun trustedHubUrl(value: String): Boolean = try {
    URI(value).let { it.scheme == "https" && it.userInfo == null && it.fragment == null && (it.port == -1 || it.port == 443) &&
        (it.host == "huggingface.co" || it.host?.endsWith(".huggingface.co") == true || it.host?.endsWith(".hf.co") == true) }
} catch (_: Exception) { false }
internal fun status(response: HubResponse) {
    when (response.status) { 401, 403 -> fail(CatalogReason.HTTP_UNAUTHORIZED); 429 -> fail(CatalogReason.RATE_LIMITED) }
    if (response.status !in 200..299) fail(CatalogReason.UNAVAILABLE)
}
internal fun authHeaders(credentials: HubCredentials?): Map<String, String> {
    val token = try { credentials?.token() } catch (_: Exception) { fail(CatalogReason.HTTP_UNAUTHORIZED) } ?: return emptyMap()
    if (token.length !in 1..4096 || token.any { it.code !in 33..126 }) fail(CatalogReason.HTTP_UNAUTHORIZED)
    return mapOf("Authorization" to "Bearer $token")
}
internal fun component(value: String) = java.net.URLEncoder.encode(value, "UTF-8").replace("+", "%20")
