package com.netguard.app

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class InternetAuditor(
    private val context: android.content.Context,
    private val loadAsset: (String) -> ByteArray,
) {
    private val knownDomains = listOf("example.com", "cloudflare.com", "www.google.com", "www.microsoft.com")

    suspend fun runAudit(
        wifi: WifiContext,
        control: ScanControl,
        emit: suspend (String, Map<String, Any?>) -> Unit,
    ): List<AuditCheck> {
        ensureWifiIsActive()
        val checks = mutableListOf<AuditCheck>()

        suspend fun runStage(index: Int, total: Int, name: String, block: suspend () -> List<AuditCheck>) {
            control.check()
            emit("progress", mapOf("completed" to index, "total" to total, "stage" to name))
            try {
                val produced = block()
                currentCoroutineContext().ensureActive()
                control.check()
                checks.addAll(produced)
                produced.forEach { emit("check", mapOf("check" to it.toMap())) }
            } catch (error: kotlinx.coroutines.CancellationException) {
                throw error
            } catch (error: Exception) {
                val fallback = AuditCheck(
                    "dns.$name", "warn", "low",
                    mapOf("reason" to "check_unavailable", "errorType" to error.javaClass.simpleName),
                )
                checks.add(fallback)
                emit("check", mapOf("check" to fallback.toMap()))
            }
            emit("progress", mapOf("completed" to index + 1, "total" to total, "stage" to name))
        }

        emit("start", mapOf("total" to 6))
        runStage(0, 6, "hijack") { listOf(checkDnsHijack(control)) }
        runStage(1, 6, "leak") { listOf(checkDnsLeak(control)) }
        runStage(2, 6, "mitm") { listOf(checkCertificatePins(wifi.network, control)) }
        runStage(3, 6, "captive_portal") { listOf(checkCaptivePortal(wifi.network, control)) }
        var latencyMs: Long? = null
        var lossPercent = 0
        runStage(4, 6, "latency") {
            val health = measureLatency(wifi.network, control)
            latencyMs = health.first
            lossPercent = health.second
            listOf(
                AuditCheck(
                    "dns.latency",
                    if (latencyMs == null) "warn" else if (latencyMs!! in 0..180) "pass" else if (latencyMs!! < 600) "warn" else "fail",
                    if (latencyMs != null && latencyMs!! in 0..180) "info" else "low",
                    mapOf(
                        "averageMs" to latencyMs,
                        "samples" to 5,
                        "successfulSamples" to (5 - lossPercent / 20),
                        "inconclusive" to (latencyMs == null),
                    ),
                ),
                AuditCheck(
                    "dns.packet_loss",
                    if (lossPercent == 0) "pass" else "warn",
                    if (lossPercent == 0) "info" else if (lossPercent < 100) "medium" else "low",
                    mapOf(
                        "lossPercent" to lossPercent,
                        "samples" to 5,
                        "method" to "https-request-estimate",
                        "inconclusive" to (lossPercent == 100),
                    ),
                ),
            )
        }
        runStage(5, 6, "download_speed") {
            val speed = measureDownloadSpeed(wifi.network, control)
            listOf(
                AuditCheck(
                    "dns.download_speed",
                    if (speed == null) "warn" else if (speed.first >= 10.0) "pass" else "warn",
                    "info",
                    mapOf(
                        "mbps" to speed?.first?.let { Math.round(it * 100.0) / 100.0 },
                        "testBytes" to (speed?.second ?: 0),
                        "requestedBytes" to 5_000_000,
                        "inconclusive" to (speed == null),
                        "averageLatencyMs" to latencyMs,
                        "lossPercent" to lossPercent,
                    ),
                ),
            )
        }
        return checks
    }

    private fun ensureWifiIsActive() {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val caps = connectivity?.activeNetwork?.let(connectivity::getNetworkCapabilities)
        val mobileOnly = caps != null &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        if (mobileOnly) {
            throw NetGuardException("MOBILE_DATA_ONLY", "Internet health must be measured while Wi-Fi is active, not mobile data.")
        }
    }

    private suspend fun checkDnsHijack(control: ScanControl): AuditCheck {
        if (DnsVpnService.isRunning && NetworkSafety.preferences(context).getBoolean(NetworkSafety.KEY_OWN_VPN, false)) {
            return AuditCheck(
                "dns.hijack", "pass", "info",
                mapOf(
                    "checked" to false,
                    "reason" to "protection_active_doh",
                    "note" to "System DNS already terminates in NetGuard's selected DoH upstream; run this comparison with protection off.",
                ),
            )
        }
        val comparisons = mutableListOf<Map<String, Any?>>()
        var suspicious = false
        var mismatches = 0
        var unavailable = 0
        for (domain in knownDomains) {
            control.check()
            val cloudflare = runCatching {
                DohClient.lookupA(DohClient.upstreams.getValue("cloudflare"), domain)
            }.getOrDefault(emptyList())
            val google = runCatching {
                DohClient.lookupA(DohClient.upstreams.getValue("google"), domain)
            }.getOrDefault(emptyList())
            val system = withTimeoutOrNull(4000) {
                runInterruptible(Dispatchers.IO) {
                    runCatching {
                        InetAddress.getAllByName(domain).filterIsInstance<Inet4Address>()
                            .mapNotNull { it.hostAddress }.distinct()
                    }.getOrDefault(emptyList())
                }
            }.orEmpty()
            val resolverUnavailable = system.isEmpty() || (cloudflare.isEmpty() && google.isEmpty())
            if (resolverUnavailable) unavailable++
            val sinkhole = system.isNotEmpty() && system.all { isSinkholeAddress(it) }
            val disagreesWithBoth = system.isNotEmpty() &&
                ((cloudflare.isNotEmpty() && system.none(cloudflare::contains)) ||
                    (google.isNotEmpty() && system.none(google::contains)))
            // Public CDNs legitimately return disjoint addresses by resolver/geography/ECS.
            // Only a loopback, zero, or RFC1918 sinkhole is strong enough for a hard failure.
            val definiteMismatch = sinkhole
            if (definiteMismatch) suspicious = true
            if (disagreesWithBoth || sinkhole) mismatches++
            comparisons.add(
                mapOf(
                    "domain" to domain,
                    "system" to system.take(8),
                    "cloudflare" to cloudflare.take(8),
                    "google" to google.take(8),
                    "sinkhole" to sinkhole,
                    "unavailable" to resolverUnavailable,
                    "mismatch" to (!resolverUnavailable && (disagreesWithBoth || sinkhole)),
                    "note" to "Public CDN addresses may legitimately differ between resolvers.",
                ),
            )
        }
        return AuditCheck(
            "dns.hijack",
            if (suspicious) "fail" else if (mismatches > 0 || unavailable > 0) "warn" else "pass",
            if (suspicious) "high" else if (mismatches > 0 || unavailable > 0) "low" else "none",
            mapOf("mismatches" to mismatches, "unavailable" to unavailable, "domains" to comparisons),
        )
    }

    private suspend fun checkDnsLeak(control: ScanControl): AuditCheck {
        control.check()
        val prefs = NetworkSafety.preferences(context)
        if (!prefs.getBoolean(NetworkSafety.KEY_OWN_VPN, false) || !DnsVpnService.isRunning) {
            return AuditCheck(
                "dns.leak", "pass", "info",
                mapOf("checked" to false, "reason" to "protection_inactive"),
            )
        }
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val vpnNetwork = connectivity?.allNetworks?.firstOrNull { network ->
            connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
        val dnsServers = vpnNetwork?.let { connectivity.getLinkProperties(it)?.dnsServers }
            ?.mapNotNull { it.hostAddress }.orEmpty()
        val usesOnlyVirtualDns = dnsServers.isNotEmpty() && dnsServers.all { it == DnsVpnService.VIRTUAL_DNS_IPV4 }
        val sample = withTimeoutOrNull(4000) {
            runInterruptible(Dispatchers.IO) {
                runCatching {
                    val addresses = if (android.os.Build.VERSION.SDK_INT >= 29 && vpnNetwork != null) {
                        vpnNetwork.getAllByName("example.com").toList()
                    } else {
                        InetAddress.getAllByName("example.com").toList()
                    }
                    addresses.mapNotNull { it.hostAddress }
                }.getOrDefault(emptyList())
            }
        }.orEmpty()
        val protectionPrefs = context.getSharedPreferences(DnsVpnService.PROTECTION_PREFS, android.content.Context.MODE_PRIVATE)
        val upstreamId = protectionPrefs.getString("upstream_id", "cloudflare") ?: "cloudflare"
        val upstreamUrl = DohClient.resolveUpstream(upstreamId, protectionPrefs.getString("custom_doh_url", null))
        val doh = runCatching { DohClient.lookupA(upstreamUrl, "example.com") }.getOrDefault(emptyList())
        val answerConsistent = sample.isNotEmpty() && doh.isNotEmpty() && sample.any(doh::contains)
        val inconclusive = sample.isEmpty() || doh.isEmpty()
        return AuditCheck(
            "dns.leak",
            if (usesOnlyVirtualDns && !inconclusive) "pass" else "warn",
            if (usesOnlyVirtualDns) "low" else "medium",
            mapOf(
                "checked" to true,
                "inconclusive" to inconclusive,
                "upstreamId" to upstreamId,
                "vpnDnsServers" to dnsServers,
                "expectedVirtualDns" to DnsVpnService.VIRTUAL_DNS_IPV4,
                "resolvedThroughVpn" to sample.isNotEmpty(),
                "answerConsistent" to answerConsistent,
                "note" to "CDN answer sets can rotate; overlap is informational, not a leak verdict.",
                "limitation" to "Per-app hardcoded DNS resolvers cannot be proven leak-free without an external canary.",
            ),
        )
    }

    private fun checkCertificatePins(network: Network, control: ScanControl): AuditCheck {
        val root = JSONObject(String(loadAsset("assets/data/pinned_certificates.json"), StandardCharsets.UTF_8))
        val domains = root.getJSONArray("domains")
        val results = mutableListOf<Map<String, Any?>>()
        var validationFailure = false
        var pinMismatch = false
        for (index in 0 until domains.length()) {
            control.check()
            val item = domains.getJSONObject(index)
            val host = item.getString("host")
            // Only hosts explicitly bundled in the signed APK asset can be contacted by this check.
            if (host !in setOf("cloudflare.com", "www.google.com", "example.com")) continue
            val port = item.optInt("port", 443)
            val accepted = buildSet {
                val roots = item.optJSONArray("rootPins")
                if (roots != null) for (i in 0 until roots.length()) add(roots.getString(i).uppercase(Locale.US))
                val leaves = item.optJSONArray("leafPins")
                if (leaves != null) for (i in 0 until leaves.length()) add(leaves.getString(i).uppercase(Locale.US))
            }
            val inspection = inspectCertificate(network, host, port, accepted, control)
            if (inspection["errorKind"] == "certificate_validation") validationFailure = true
            if (inspection["matched"] == false && inspection["errorKind"] == null) pinMismatch = true
            results.add(inspection)
        }
        return AuditCheck(
            "dns.mitm",
            if (validationFailure) "fail" else if (pinMismatch || results.any { it["errorKind"] != null }) "warn" else "pass",
            if (validationFailure) "high" else if (pinMismatch) "medium" else if (results.any { it["errorKind"] != null }) "low" else "none",
            mapOf("domains" to results, "pinType" to "SHA-256 validated-chain root/leaf"),
        )
    }

    private fun inspectCertificate(
        network: Network,
        host: String,
        port: Int,
        acceptedPins: Set<String>,
        control: ScanControl,
    ): Map<String, Any?> {
        val socket = network.socketFactory.createSocket()
        control.register(socket)
        var tls: SSLSocket? = null
        return try {
            socket.connect(InetSocketAddress(host, port), 4500)
            socket.soTimeout = 4500
            val trustFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            trustFactory.init(null as KeyStore?)
            val trustManagers = trustFactory.trustManagers.filterIsInstance<X509TrustManager>()
            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(null, trustManagers.map { it as javax.net.ssl.TrustManager }.toTypedArray(), null)
            tls = sslContext.socketFactory.createSocket(socket, host, port, true) as SSLSocket
            val parameters = tls!!.sslParameters
            parameters.endpointIdentificationAlgorithm = "HTTPS"
            tls!!.sslParameters = parameters
            tls!!.soTimeout = 4500
            tls!!.startHandshake()
            val peerChain = tls!!.session.peerCertificates.filterIsInstance<X509Certificate>()
            val fingerprints = peerChain.map(::fingerprint).toMutableList()
            val last = peerChain.lastOrNull()
            // Servers commonly omit the root. Recover the verified trust anchor from Android's trust store.
            if (last != null) {
                for (manager in trustManagers) {
                    val anchor = manager.acceptedIssuers.firstOrNull { candidate ->
                        candidate.subjectX500Principal == last.issuerX500Principal && runCatching {
                            last.verify(candidate.publicKey)
                            true
                        }.getOrDefault(false)
                    }
                    if (anchor != null) fingerprints.add(fingerprint(anchor))
                }
            }
            val distinct = fingerprints.distinct()
            mapOf(
                "host" to host,
                "matched" to distinct.any(acceptedPins::contains),
                "leafSha256" to distinct.firstOrNull(),
                "chainMatched" to distinct.drop(1).any(acceptedPins::contains),
                // Full chain hashes are useful for diagnostics but contain no local network data.
                "chainSha256" to distinct,
                "subject" to peerChain.firstOrNull()?.subjectX500Principal?.name?.take(180),
            )
        } catch (error: SSLHandshakeException) {
            mapOf(
                "host" to host,
                "matched" to false,
                "errorKind" to "certificate_validation",
                "error" to (error.message?.take(160) ?: "TLS certificate validation failed"),
            )
        } catch (error: Exception) {
            mapOf(
                "host" to host,
                "matched" to false,
                "errorKind" to "network_unavailable",
                "error" to error.javaClass.simpleName,
            )
        } finally {
            control.unregister(socket)
            runCatching { tls?.close() }
            runCatching { socket.close() }
        }
    }

    private fun fingerprint(certificate: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
            .joinToString("") { "%02X".format(it.toInt() and 0xFF) }

    private fun checkCaptivePortal(network: Network, control: ScanControl): AuditCheck {
        val plain = runCatching {
            fixedEndpointRequest(network, "http", "connectivitycheck.gstatic.com", "/generate_204", 2048, control)
        }.getOrNull()
        val secure = runCatching {
            fixedEndpointRequest(network, "https", "www.gstatic.com", "/generate_204", 2048, control)
        }.getOrNull()
        val statuses = listOfNotNull(plain?.first, secure?.first)
        val captive = statuses.any { it != 204 }
        val inconclusive = !captive && (plain == null || secure == null)
        val locationHost = plain?.second?.get("location")?.let { runCatching { URI(it).host }.getOrNull() }
        return AuditCheck(
            "dns.captive_portal",
            if (captive || inconclusive) "warn" else "pass",
            if (captive) "medium" else if (inconclusive) "low" else "none",
            mapOf(
                "httpStatus" to plain?.first,
                "httpsStatus" to secure?.first,
                "expectedStatus" to 204,
                "redirectHost" to locationHost,
                "unavailable" to statuses.isEmpty(),
                "inconclusive" to inconclusive,
            ),
        )
    }

    private fun measureLatency(network: Network, control: ScanControl): Pair<Long?, Int> {
        val samples = mutableListOf<Long>()
        var failures = 0
        repeat(5) {
            control.check()
            val start = System.nanoTime()
            val response = runCatching {
                fixedEndpointRequest(network, "https", "www.gstatic.com", "/generate_204", 512, control, "HEAD")
            }.getOrNull()
            val elapsed = (System.nanoTime() - start) / 1_000_000
            if (response != null && response.first in 200..399) samples.add(elapsed) else failures++
        }
        val average = if (samples.isEmpty()) null else samples.average().toLong()
        return average to (failures * 100 / 5)
    }

    private fun measureDownloadSpeed(network: Network, control: ScanControl): Pair<Double, Int>? {
        val start = System.nanoTime()
        val downloaded = try {
            fixedEndpointRequest(
                network,
                "https",
                "speed.cloudflare.com",
                "/__down?bytes=5000000",
                5_000_000,
                control,
                "GET",
                10_000,
            ).third
        } catch (_: Exception) {
            return null
        }
        val seconds = (System.nanoTime() - start) / 1_000_000_000.0
        if (downloaded < 1024 || seconds <= 0.0) return null
        return ((downloaded * 8.0) / seconds / 1_000_000.0) to downloaded
    }

    private val allowedHealthHosts = setOf(
        "connectivitycheck.gstatic.com",
        "www.gstatic.com",
        "speed.cloudflare.com",
    )

    /** Returns status, headers and number of body bytes read. */
    private fun fixedEndpointRequest(
        network: Network,
        scheme: String,
        host: String,
        path: String,
        maxBytes: Int,
        control: ScanControl,
        method: String = "GET",
        readLimitMs: Int = 5000,
    ): Triple<Int, Map<String, String>, Int> {
        if (host !in allowedHealthHosts || (scheme == "http" && host != "connectivitycheck.gstatic.com")) {
            throw NetGuardException("ENDPOINT_NOT_ALLOWED", "Unapproved public health endpoint rejected.")
        }
        val port = if (scheme == "https") 443 else 80
        val socket = network.socketFactory.createSocket()
        control.register(socket)
        var active: Socket = socket
        return try {
            socket.connect(InetSocketAddress(host, port), 4000)
            socket.soTimeout = readLimitMs
            if (scheme == "https") {
                val tls = HttpsURLConnection.getDefaultSSLSocketFactory().createSocket(socket, host, port, true) as SSLSocket
                active = tls
                val params = tls.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                tls.sslParameters = params
                tls.soTimeout = readLimitMs
                tls.startHandshake()
            }
            val request = "$method $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: NetGuard-Health/1.0\r\n" +
                "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            active.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
            active.getOutputStream().flush()
            val input = active.getInputStream()
            val headerBytes = ByteArrayOutputStream()
            var matched = 0
            val terminator = intArrayOf(13, 10, 13, 10)
            while (headerBytes.size() < 16384) {
                val value = input.read()
                if (value < 0) break
                headerBytes.write(value)
                matched = if (value == terminator[matched]) matched + 1 else if (value == 13) 1 else 0
                if (matched == 4) break
            }
            val headerText = headerBytes.toString("ISO-8859-1")
            val lines = headerText.split("\r\n")
            val status = lines.firstOrNull()?.split(' ')?.getOrNull(1)?.toIntOrNull() ?: 0
            val headers = mutableMapOf<String, String>()
            lines.drop(1).forEach { line ->
                val colon = line.indexOf(':')
                if (colon > 0) headers[line.substring(0, colon).trim().lowercase(Locale.US)] = line.substring(colon + 1).trim()
            }
            var downloaded = 0
            if (method != "HEAD" && status !in listOf(204, 304)) {
                val buffer = ByteArray(16_384)
                val deadline = System.currentTimeMillis() + readLimitMs
                while (downloaded < maxBytes && System.currentTimeMillis() < deadline) {
                    currentCoroutineContextCheck(control)
                    val read = input.read(buffer, 0, minOf(buffer.size, maxBytes - downloaded))
                    if (read < 0) break
                    downloaded += read
                }
            }
            Triple(status, headers, downloaded)
        } finally {
            control.unregister(socket)
            runCatching { active.close() }
            runCatching { socket.close() }
        }
    }

    private fun currentCoroutineContextCheck(control: ScanControl) = control.check()

    private fun isSinkholeAddress(ip: String): Boolean {
        if (ip == "0.0.0.0" || ip.startsWith("127.")) return true
        return try {
            NetworkSafety.isPrivateIpv4(NetworkSafety.parseIpv4(ip))
        } catch (_: Exception) {
            false
        }
    }
}
