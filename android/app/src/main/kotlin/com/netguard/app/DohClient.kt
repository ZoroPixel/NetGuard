package com.netguard.app

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Locale

object DohClient {
    val upstreams = linkedMapOf(
        "cloudflare" to "https://cloudflare-dns.com/dns-query",
        "google" to "https://dns.google/dns-query",
        "quad9" to "https://dns.quad9.net/dns-query",
    )

    fun resolveUpstream(id: String?, customUrl: String?): String {
        if (id == "custom") return validateCustomUrl(customUrl)
        return upstreams[id] ?: upstreams.getValue("cloudflare")
    }

    fun validateCustomUrl(value: String?): String {
        val raw = value?.trim().orEmpty()
        if (raw.length !in 12..512) {
            throw NetGuardException("INVALID_DOH_URL", "Enter a valid HTTPS DNS-over-HTTPS URL.")
        }
        return try {
            val uri = URI(raw)
            require(uri.scheme?.lowercase(Locale.US) == "https")
            require(!uri.host.isNullOrBlank())
            require(uri.userInfo == null)
            require(uri.fragment == null)
            raw
        } catch (_: Exception) {
            throw NetGuardException("INVALID_DOH_URL", "Custom DoH must be an HTTPS URL without embedded credentials.")
        }
    }

    suspend fun lookupA(upstreamUrl: String, domain: String): List<String> = withContext(Dispatchers.IO) {
        val query = DnsProtocol.buildQuery(domain, 1)
        val id = DnsProtocol.transactionId(query)
        val response = queryWire(upstreamUrl, query)
        DnsProtocol.parseAddresses(response, id, 1)
    }

    suspend fun queryWire(upstreamUrl: String, query: ByteArray, timeoutMs: Int = 4000): ByteArray =
        withContext(Dispatchers.IO) {
            val endpoint = if (upstreams.containsValue(upstreamUrl)) upstreamUrl else validateCustomUrl(upstreamUrl)
            val connection = (URL(endpoint).openConnection() as HttpURLConnection)
            try {
                connection.requestMethod = "POST"
                connection.connectTimeout = timeoutMs.coerceIn(1000, 8000)
                connection.readTimeout = timeoutMs.coerceIn(1000, 8000)
                connection.instanceFollowRedirects = false
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/dns-message")
                connection.setRequestProperty("Accept", "application/dns-message")
                connection.setRequestProperty("User-Agent", "NetGuard-DNS/1.0")
                connection.setFixedLengthStreamingMode(query.size)
                connection.outputStream.use { it.write(query) }
                val status = connection.responseCode
                if (status != 200) {
                    throw NetGuardException("DOH_FAILED", "DNS-over-HTTPS upstream returned HTTP $status.")
                }
                if (connection.contentLength > 65535) {
                    throw NetGuardException("DOH_FAILED", "Oversized DNS response rejected.")
                }
                val bytes = connection.inputStream.use { input ->
                    val output = ByteArrayOutputStream()
                    val buffer = ByteArray(4096)
                    val deadline = System.currentTimeMillis() + timeoutMs.coerceIn(1000, 8000) + 1000
                    while (true) {
                        if (System.currentTimeMillis() > deadline) {
                            throw NetGuardException("DOH_FAILED", "DNS-over-HTTPS response deadline exceeded.")
                        }
                        val read = input.read(buffer)
                        if (read < 0) break
                        if (output.size() + read > 65535) {
                            throw NetGuardException("DOH_FAILED", "Oversized DNS response rejected.")
                        }
                        output.write(buffer, 0, read)
                    }
                    output.toByteArray()
                }
                if (bytes.size < 12 || DnsProtocol.transactionId(bytes) != DnsProtocol.transactionId(query) ||
                    !DnsProtocol.matchesFirstQuestion(query, bytes)
                ) {
                    throw NetGuardException("DOH_FAILED", "Malformed or mismatched DNS response.")
                }
                bytes
            } finally {
                connection.disconnect()
            }
        }
}
