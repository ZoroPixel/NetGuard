package com.netguard.app

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.nio.charset.StandardCharsets
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.HttpsURLConnection

data class ScanTuning(val concurrency: Int = 50, val timeoutMs: Int = 1000) {
    val safeConcurrency = concurrency.coerceIn(1, 100)
    val safeTimeoutMs = timeoutMs.coerceIn(250, 5000)
}

class ScanControl {
    private val cancelled = AtomicBoolean(false)
    private val sockets = ConcurrentHashMap.newKeySet<Socket>()

    val isCancelled: Boolean get() = cancelled.get()

    fun register(socket: Socket) {
        if (cancelled.get()) {
            runCatching { socket.close() }
            throw CancellationException("Scan cancelled")
        }
        sockets.add(socket)
        if (cancelled.get() && sockets.remove(socket)) {
            runCatching { socket.close() }
            throw CancellationException("Scan cancelled")
        }
    }

    fun unregister(socket: Socket) {
        sockets.remove(socket)
    }

    fun check() {
        if (cancelled.get()) throw CancellationException("Scan cancelled")
    }

    fun cancel() {
        if (cancelled.compareAndSet(false, true)) {
            sockets.forEach { socket -> runCatching { socket.close() } }
            sockets.clear()
        }
    }
}

data class OpenTcpPort(
    val port: Int,
    val service: String,
    val risk: String,
    val banner: String?,
    val product: String?,
    val version: String?,
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "port" to port,
        "service" to service,
        "risk" to risk,
        "banner" to banner,
        "product" to product,
        "version" to version,
    )
}

class NetworkScanner(private val context: android.content.Context) {
    private val discovery = SsdpMdnsDiscovery(context)

    suspend fun discoverDevices(
        wifi: WifiContext,
        tuning: ScanTuning,
        control: ScanControl,
        emit: suspend (event: String, data: Map<String, Any?>) -> Unit,
    ): List<Map<String, Any?>> = supervisorScope {
        val snapshot = wifi.snapshot
        val prefix = snapshot.scanPrefixLength
        val hostBits = 32 - prefix
        val hostCount = ((1L shl hostBits) - 2L).coerceIn(1L, 254L)
        val base = NetworkSafety.parseIpv4(snapshot.phoneIp) and NetworkSafety.maskForPrefix(prefix)
        val hosts = (1L..hostCount).map { offset -> NetworkSafety.longToIp(base + offset) }.let { localHosts ->
            if (snapshot.gatewayIp in localHosts) localHosts else localHosts + snapshot.gatewayIp
        }
        val total = hosts.size
        val completed = AtomicInteger(0)
        val found = AtomicInteger(0)
        val semaphore = Semaphore(tuning.safeConcurrency)
        val emitted = ConcurrentHashMap.newKeySet<String>()
        val hitsByIp = ConcurrentHashMap<String, MutableList<DiscoveryHit>>()
        val results = ConcurrentHashMap<String, Map<String, Any?>>()

        fun recordHit(hit: DiscoveryHit) {
            val list = hitsByIp.computeIfAbsent(hit.ip) {
                Collections.synchronizedList(mutableListOf())
            }
            list.add(hit)
        }

        emit("start", mapOf("total" to total))
        val ssdpJob = async(Dispatchers.IO) {
            discovery.discoverSsdp(wifi.network, snapshot).onEach(::recordHit)
        }
        val mdnsJob = async(Dispatchers.IO) {
            discovery.discoverMdns(snapshot).onEach(::recordHit)
        }

        hosts.map { ip ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    control.check()
                    currentCoroutineContext().ensureActive()
                    val ports = mutableListOf<Int>()
                    for (port in PortCatalog.commonDiscoveryPorts) {
                        control.check()
                        if (openTcpPort(wifi.network, ip, port, tuning.safeTimeoutMs, false, control) != null) {
                            ports.add(port)
                        }
                    }
                    // InetAddress.isReachable cannot be bound to an Android Network. Only use it
                    // when Wi-Fi (or our own DNS VPN over Wi-Fi) is the default route; otherwise
                    // the Wi-Fi-bound TCP probes above are the entire reachability check.
                    val reachable = ports.isNotEmpty() || (canUseSystemWifiPath(wifi) && try {
                        InetAddress.getByName(ip).isReachable(tuning.safeTimeoutMs)
                    } catch (_: Exception) {
                        false
                    })
                    if (reachable) {
                        val device = buildDevice(wifi, ip, ports, emptyList(), control)
                        results[ip] = device
                        if (emitted.add(ip)) {
                            found.incrementAndGet()
                            emit("device", mapOf("device" to device))
                        }
                    }
                    val done = completed.incrementAndGet()
                    emit(
                        "progress",
                        mapOf("completed" to done, "total" to total, "found" to found.get()),
                    )
                }
            }
        }.awaitAll()

        // Discovery-only devices (some block both ICMP and inbound TCP) are merged afterwards.
        try {
            ssdpJob.await()
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            // TCP/ICMP results remain useful if SSDP is unsupported.
        }
        try {
            mdnsJob.await()
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            // TCP/ICMP results remain useful if NSD is unsupported.
        }
        currentCoroutineContext().ensureActive()
        control.check()
        for ((ip, hits) in hitsByIp) {
            val existing = results[ip]
            val hitPorts = hits.mapNotNull { it.port }.filter { it != 1900 && it != 5353 }
            if (existing == null) {
                val device = buildDevice(wifi, ip, hitPorts, hits, control)
                results[ip] = device
            } else {
                val existingPorts = (existing["openPorts"] as? List<*>)?.filterIsInstance<Int>().orEmpty()
                val hostname = existing["hostname"] as? String
                    ?: hits.firstNotNullOfOrNull { it.hostname }
                val updated = LinkedHashMap(existing)
                val mergedPorts = (existingPorts + hitPorts).distinct().sorted()
                updated["openPorts"] = mergedPorts
                updated["hostname"] = hostname
                updated["services"] = hits.map(DiscoveryHit::toMap)
                updated["deviceType"] = PortCatalog.guessDeviceType(
                    ip,
                    snapshot.gatewayIp,
                    hostname,
                    mergedPorts,
                    hits.mapNotNull { it.service },
                )
                results[ip] = updated
            }
            if (emitted.add(ip)) {
                found.incrementAndGet()
                emit("device", mapOf("device" to results.getValue(ip)))
            } else {
                // Send the enriched mDNS/SSDP record so Flutter can update service names and type.
                emit("device", mapOf("device" to results.getValue(ip), "enrichment" to true))
            }
        }

        results.values.sortedBy { NetworkSafety.parseIpv4(it["ip"] as String) }
    }

    suspend fun scanPorts(
        wifi: WifiContext,
        targetIp: String,
        ports: List<Int>,
        tuning: ScanTuning,
        control: ScanControl,
        emit: suspend (event: String, data: Map<String, Any?>) -> Unit,
    ): List<OpenTcpPort> = coroutineScope {
        NetworkSafety.requireAllowedTarget(wifi.snapshot, targetIp)
        val uniquePorts = ports.distinct().filter { it in 1..65535 }.sorted()
        if (uniquePorts.isEmpty()) {
            throw NetGuardException("INVALID_PORT_RANGE", "At least one valid TCP port is required.")
        }
        val completed = AtomicInteger(0)
        val found = AtomicInteger(0)
        val nextIndex = AtomicInteger(0)
        val openPorts = Collections.synchronizedList(mutableListOf<OpenTcpPort>())
        emit("start", mapOf("total" to uniquePorts.size, "target" to targetIp))
        // A bounded worker pool avoids allocating tens of thousands of coroutines for a full custom range.
        (0 until minOf(tuning.safeConcurrency, uniquePorts.size)).map {
            async(Dispatchers.IO) {
                while (true) {
                    val index = nextIndex.getAndIncrement()
                    if (index >= uniquePorts.size) break
                    val port = uniquePorts[index]
                    control.check()
                    currentCoroutineContext().ensureActive()
                    val open = openTcpPort(wifi.network, targetIp, port, tuning.safeTimeoutMs, true, control)
                    if (open != null) {
                        openPorts.add(open)
                        found.incrementAndGet()
                        emit("port", mapOf("result" to open.toMap()))
                    }
                    val done = completed.incrementAndGet()
                    if (open != null || done % 5 == 0 || done == uniquePorts.size) {
                        emit(
                            "progress",
                            mapOf(
                                "completed" to done,
                                "total" to uniquePorts.size,
                                "found" to found.get(),
                            ),
                        )
                    }
                }
            }
        }.awaitAll()
        openPorts.sortedBy { it.port }
    }

    suspend fun openTcpPort(
        network: android.net.Network,
        ip: String,
        port: Int,
        timeoutMs: Int,
        grabBanner: Boolean,
        control: ScanControl,
    ): OpenTcpPort? {
        control.check()
        val socket = try {
            network.socketFactory.createSocket()
        } catch (_: Exception) {
            return null
        }
        control.register(socket)
        var tlsSocket: SSLSocket? = null
        try {
            socket.connect(InetSocketAddress(ip, port), timeoutMs)
            control.check()
            if (!grabBanner) {
                return OpenTcpPort(port, PortCatalog.serviceName(port), PortCatalog.riskFor(port), null, null, null)
            }
            val banner = readBanner(socket, ip, port) { created -> tlsSocket = created }
            val identity = PortCatalog.parseIdentity(PortCatalog.serviceName(port), banner)
            return OpenTcpPort(
                port = port,
                service = PortCatalog.serviceName(port),
                risk = PortCatalog.riskFor(port),
                banner = banner,
                product = identity.product,
                version = identity.version,
            )
        } catch (error: SocketException) {
            if (control.isCancelled) throw CancellationException("Scan cancelled")
            return null
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            return null
        } finally {
            control.unregister(socket)
            runCatching { tlsSocket?.close() }
            runCatching { socket.close() }
        }
    }

    private fun readBanner(
        socket: Socket,
        ip: String,
        port: Int,
        onTlsSocket: (SSLSocket) -> Unit,
    ): String? {
        val tlsPorts = setOf(443, 465, 636, 8443, 989, 990, 993, 995, 2083, 2087)
        val activeSocket: Socket = if (port in tlsPorts) {
            try {
                val tls = HttpsURLConnection.getDefaultSSLSocketFactory().createSocket(socket, ip, port, true) as SSLSocket
                onTlsSocket(tls)
                tls.soTimeout = 1000
                tls.startHandshake()
                tls
            } catch (_: Exception) {
                return null
            }
        } else socket
        return try {
            activeSocket.soTimeout = 1000
            if (port in setOf(80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 10000) ||
                port in tlsPorts && port in setOf(443, 8443, 2083, 2087)
            ) {
                val request = "HEAD / HTTP/1.0\r\nHost: $ip\r\nUser-Agent: NetGuard-Local-Audit/1.0\r\nConnection: close\r\n\r\n"
                activeSocket.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
                activeSocket.getOutputStream().flush()
            }
            val buffer = ByteArray(512)
            val count = activeSocket.getInputStream().read(buffer)
            if (count <= 0) null else PortCatalog.cleanBanner(
                String(buffer, 0, count, StandardCharsets.ISO_8859_1),
            ).ifBlank { null }
        } catch (_: Exception) {
            null
        }
    }

    private fun canUseSystemWifiPath(wifi: WifiContext): Boolean {
        val connectivity = context.getSystemService(android.net.ConnectivityManager::class.java) ?: return false
        val active = connectivity.activeNetwork ?: return false
        val capabilities = connectivity.getNetworkCapabilities(active) ?: return false
        if (active == wifi.network || capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) return true
        return capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) &&
            DnsVpnService.isRunning &&
            NetworkSafety.preferences(context).getBoolean(NetworkSafety.KEY_OWN_VPN, false)
    }

    private suspend fun buildDevice(
        wifi: WifiContext,
        ip: String,
        ports: List<Int>,
        hits: List<DiscoveryHit>,
        control: ScanControl,
    ): Map<String, Any?> {
        control.check()
        val snapshot = wifi.snapshot
        val mdnsName = hits.firstNotNullOfOrNull { it.hostname }
        val reverseName = if (mdnsName == null && canUseSystemWifiPath(wifi)) {
            withTimeoutOrNull(1000) {
                runInterruptible(Dispatchers.IO) {
                    try {
                        InetAddress.getByName(ip).canonicalHostName.takeUnless { it == ip || it.isBlank() }
                    } catch (_: Exception) {
                        null
                    }
                }
            }
        } else null
        val hostname = mdnsName ?: reverseName
        val mergedPorts = (ports + hits.mapNotNull { it.port }).filter { it != 1900 && it != 5353 }.distinct().sorted()
        val mac = if (ip == snapshot.gatewayIp) snapshot.bssid else null
        return mapOf(
            "ip" to ip,
            "hostname" to hostname,
            // Android 10+ intentionally prohibits reading neighbor MACs from /proc/net/arp.
            // The gateway's Wi-Fi BSSID is supplied separately only when Android exposes it.
            "mac" to mac,
            "macSource" to if (mac != null) "wifi-bssid" else null,
            "vendor" to "Unknown",
            "openPorts" to mergedPorts,
            "services" to hits.map(DiscoveryHit::toMap),
            "deviceType" to PortCatalog.guessDeviceType(
                ip,
                snapshot.gatewayIp,
                hostname,
                mergedPorts,
                hits.mapNotNull { it.service },
            ),
            "isGateway" to (ip == snapshot.gatewayIp),
            "isThisDevice" to (ip == snapshot.phoneIp),
        )
    }
}
