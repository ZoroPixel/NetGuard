package com.netguard.app

import android.content.Context
import android.net.Network
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.net.DatagramPacket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.util.Collections
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.math.min

data class DiscoveryHit(
    val ip: String,
    val hostname: String?,
    val source: String,
    val service: String?,
    val port: Int? = null,
    val server: String? = null,
    val location: String? = null,
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "ip" to ip,
        "hostname" to hostname,
        "source" to source,
        "service" to service,
        "port" to port,
        "server" to server,
        "location" to location,
    )
}

/** Passive/local-standard SSDP and Android NSD discovery, never ARP spoofing or packet injection. */
class SsdpMdnsDiscovery(private val context: Context) {
    private val wifiManager = context.applicationContext.getSystemService(WifiManager::class.java)
    private val resolveMutex = Mutex()

    suspend fun discoverSsdp(
        network: Network,
        snapshot: NetworkSnapshot,
        timeoutMs: Int = 2500,
        gatewayOnly: Boolean = false,
    ): List<DiscoveryHit> = withContext(Dispatchers.IO) {
        val hits = linkedMapOf<String, DiscoveryHit>()
        withMulticastLock {
            val socket = MulticastSocket()
            try {
                network.bindSocket(socket)
                socket.soTimeout = 250
                socket.timeToLive = 2
                val query = (
                    "M-SEARCH * HTTP/1.1\r\n" +
                        "HOST: 239.255.255.255:1900\r\n" +
                        "MAN: \"ssdp:discover\"\r\n" +
                        "MX: 2\r\n" +
                        "ST: ssdp:all\r\n\r\n"
                    ).toByteArray(StandardCharsets.US_ASCII)
                val group = InetAddress.getByName("239.255.255.255")
                socket.send(DatagramPacket(query, query.size, group, 1900))
                val deadline = System.currentTimeMillis() + timeoutMs
                val buffer = ByteArray(4096)
                while (System.currentTimeMillis() < deadline) {
                    currentCoroutineContext().ensureActive()
                    val packet = DatagramPacket(buffer, buffer.size)
                    try {
                        val remaining = (deadline - System.currentTimeMillis()).toInt()
                        socket.soTimeout = min(250, remaining.coerceAtLeast(1))
                        socket.receive(packet)
                    } catch (_: SocketTimeoutException) {
                        continue
                    }
                    val ip = packet.address?.hostAddress ?: continue
                    val allowed = try {
                        NetworkSafety.requireAllowedTarget(snapshot, ip, gatewayOnly)
                        true
                    } catch (_: NetGuardException) {
                        false
                    }
                    if (!allowed) continue
                    val text = String(packet.data, packet.offset, packet.length, StandardCharsets.ISO_8859_1)
                    if (!text.startsWith("HTTP/1.1 200", ignoreCase = true) &&
                        !text.startsWith("NOTIFY ", ignoreCase = true)
                    ) continue
                    val headers = parseHeaders(text)
                    val service = headers["ST"] ?: headers["NT"] ?: "UPnP device"
                    val usn = headers["USN"]
                    val host = headers["SERVER"]?.let { server ->
                        Regex("(?i)(?:[a-z0-9.-]+\\.)?(?:upnp|dlna)[^/]*").find(server)?.value
                    }
                    val key = "$ip|${headers["LOCATION"] ?: usn ?: service}"
                    hits[key] = DiscoveryHit(
                        ip = ip,
                        hostname = host,
                        source = "ssdp",
                        service = service.take(160),
                        port = 1900,
                        server = headers["SERVER"]?.take(200),
                        location = headers["LOCATION"]?.takeIf { isLocalHttpUrl(it, snapshot) }?.take(300),
                    )
                }
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                // Discovery is best-effort; TCP/ICMP discovery still produces useful results.
            } finally {
                runCatching { socket.close() }
            }
        }
        hits.values.toList()
    }

    suspend fun discoverMdns(
        snapshot: NetworkSnapshot,
        timeoutMs: Int = 3500,
    ): List<DiscoveryHit> = coroutineScope {
        val manager = context.getSystemService(NsdManager::class.java) ?: return@coroutineScope emptyList()
        val serviceTypes = listOf(
            "_http._tcp.",
            "_ipp._tcp.",
            "_googlecast._tcp.",
            "_airplay._tcp.",
            "_smb._tcp.",
        )
        withMulticastLock {
            serviceTypes.map { type ->
                async(Dispatchers.IO) { discoverNsdType(manager, type, snapshot, timeoutMs) }
            }.awaitAll().flatten()
        }
    }

    private suspend fun discoverNsdType(
        manager: NsdManager,
        serviceType: String,
        snapshot: NetworkSnapshot,
        timeoutMs: Int,
    ): List<DiscoveryHit> {
        val found = Channel<NsdServiceInfo>(Channel.UNLIMITED)
        val results = Collections.synchronizedList(mutableListOf<DiscoveryHit>())
        var discovering = false
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) = Unit
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                found.close()
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit
            override fun onDiscoveryStopped(serviceType: String) {
                found.close()
            }
            override fun onServiceFound(service: NsdServiceInfo) {
                if (service.serviceType?.contains(serviceType.removeSuffix("."), ignoreCase = true) == true ||
                    service.serviceType?.contains(serviceType, ignoreCase = true) == true
                ) {
                    found.trySend(service)
                }
            }
            override fun onServiceLost(service: NsdServiceInfo) = Unit
        }
        try {
            manager.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
            discovering = true
            try {
                withTimeout(timeoutMs.toLong()) {
                    while (true) {
                        val service = found.receive()
                        val hit = withTimeoutOrNull(1300) {
                            resolveMutex.withLock { resolveService(manager, service, serviceType, snapshot) }
                        }
                        if (hit != null) results.add(hit)
                    }
                }
            } catch (_: TimeoutCancellationException) {
                // Expected end of the bounded discovery window.
            } catch (_: kotlinx.coroutines.channels.ClosedReceiveChannelException) {
                // Android failed or stopped discovery; return whatever was resolved.
            }
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            // NSD can be unavailable or busy (for example during another app's discovery).
        } finally {
            if (discovering) runCatching { manager.stopServiceDiscovery(listener) }
            found.close()
        }
        return results
    }

    private suspend fun resolveService(
        manager: NsdManager,
        service: NsdServiceInfo,
        serviceType: String,
        snapshot: NetworkSnapshot,
    ): DiscoveryHit? = suspendCancellableCoroutine { continuation ->
        val resumed = AtomicBoolean(false)
        val listener = object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                if (resumed.compareAndSet(false, true)) continuation.resume(null)
            }

            @Suppress("DEPRECATION")
            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                val address = serviceInfo.host
                val ip = address?.hostAddress
                val valid = address is Inet4Address && ip != null && try {
                    NetworkSafety.requireAllowedTarget(snapshot, ip)
                    true
                } catch (_: NetGuardException) {
                    false
                }
                val hit = if (valid && ip != null) {
                    DiscoveryHit(
                        ip = ip,
                        hostname = serviceInfo.serviceName?.removeSuffix(".")?.take(120),
                        source = "mdns",
                        service = serviceType.removeSuffix("."),
                        port = serviceInfo.port,
                    )
                } else null
                if (resumed.compareAndSet(false, true)) continuation.resume(hit)
            }
        }
        continuation.invokeOnCancellation { resumed.set(true) }
        try {
            @Suppress("DEPRECATION")
            manager.resolveService(service, listener)
        } catch (_: Exception) {
            if (resumed.compareAndSet(false, true)) continuation.resume(null)
        }
    }

    private fun parseHeaders(response: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        for (line in response.split("\r\n", "\n").drop(1)) {
            val colon = line.indexOf(':')
            if (colon > 0) {
                map[line.substring(0, colon).trim().uppercase(Locale.US)] =
                    line.substring(colon + 1).trim()
            }
        }
        return map
    }

    private fun isLocalHttpUrl(url: String, snapshot: NetworkSnapshot): Boolean {
        return try {
            val uri = java.net.URI(url)
            if (uri.scheme?.lowercase(Locale.US) !in listOf("http", "https")) return false
            val host = uri.host ?: return false
            NetworkSafety.requireAllowedTarget(snapshot, host)
            true
        } catch (_: Exception) {
            false
        }
    }

    private suspend fun <T> withMulticastLock(block: suspend () -> T): T {
        val lock = try {
            wifiManager?.createMulticastLock("netguard-discovery")?.apply {
                setReferenceCounted(true)
                acquire()
            }
        } catch (_: SecurityException) {
            null
        }
        return try {
            block()
        } finally {
            runCatching { if (lock?.isHeld == true) lock.release() }
        }
    }
}
