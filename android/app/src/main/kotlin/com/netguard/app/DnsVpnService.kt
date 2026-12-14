package com.netguard.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.LruCache
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.IDN
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class DnsVpnService : VpnService() {
    private lateinit var serviceScope: CoroutineScope
    private var vpnInterface: ParcelFileDescriptor? = null
    private var input: FileInputStream? = null
    private var output: FileOutputStream? = null
    private var packetJob: kotlinx.coroutines.Job? = null
    private var boundWifi: Network? = null
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private val shutdownLock = Any()
    @Volatile private var shuttingDown = false
    private val writeLock = Any()
    private val querySemaphore = Semaphore(32)
    private val random = SecureRandom()
    private val packetId = AtomicInteger(1)
    private val tcpFlows = ConcurrentHashMap<TcpFlowKey, TcpFlow>()
    private val cache = object : LruCache<String, CachedResponse>(2 * 1024 * 1024) {
        override fun sizeOf(key: String, value: CachedResponse): Int = value.wire.size.coerceAtLeast(1)
    }
    @Volatile private var activeConfig: FilterConfig? = null
    private var lastNotificationUpdate = 0L

    data class FilterConfig(
        val upstreamId: String,
        val upstreamUrl: String,
        val blocked: Set<String>,
        val allowed: Set<String>,
    )

    private data class CachedResponse(val wire: ByteArray, val expiresAt: Long)

    private data class TcpFlowKey(
        val clientIp: String,
        val clientPort: Int,
        val serverIp: String,
    )

    private class PendingTcpSegment(
        val sequence: Long,
        val payload: ByteArray,
        var sentAt: Long = 0L,
        var retries: Int = 0,
    )

    private class TcpFlow(
        var serverSequence: Long,
        var nextClientSequence: Long,
        var established: Boolean = false,
        var closing: Boolean = false,
        var finSequence: Long? = null,
        var lastActivity: Long = System.currentTimeMillis(),
    ) {
        val received = ByteArrayOutputStream()
        val unacked = mutableListOf<PendingTcpSegment>()
        val synSequence: Long = (serverSequence - 1) and 0xFFFFFFFFL
    }

    private data class UdpRequest(
        val clientIp: ByteArray,
        val serverIp: ByteArray,
        val clientPort: Int,
        val serverPort: Int,
    )

    override fun onCreate() {
        super.onCreate()
        serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        blockedTotal.set(NetworkSafety.preferences(this).getLong(KEY_BLOCKED_TOTAL, 0L))
        createNotificationChannel()
        serviceScope.launch { flushBlockedLoop() }
        serviceScope.launch { tcpMaintenanceLoop() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: if (
            NetworkSafety.preferences(this).getBoolean(NetworkSafety.KEY_OWN_VPN, false) &&
            NetworkSafety.preferences(this).getBoolean(NetworkSafety.KEY_CONSENT, false)
        ) ACTION_START else null
        when (action) {
            ACTION_STOP -> {
                shutdown("user", revoked = false)
                return START_NOT_STICKY
            }
            ACTION_CONFIG -> {
                if (!isRunning) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                runCatching { loadConfig() }.onSuccess {
                    activeConfig = it
                    synchronized(cache) { cache.evictAll() }
                    emitStatus()
                }.onFailure { error ->
                    emitEvent(mapOf("type" to "error", "code" to "INVALID_DOH_URL", "message" to error.message))
                }
                return START_STICKY
            }
            ACTION_START -> {
                try {
                    startForegroundWithNotification()
                    val config = loadConfig()
                    if (vpnInterface == null) {
                        val descriptor = establishTunnel() ?: run {
                            emitEvent(mapOf("type" to "error", "code" to "VPN_PERMISSION_REVOKED", "message" to "VPN permission was not granted or was revoked."))
                            shutdown("permission", revoked = true)
                            return START_NOT_STICKY
                        }
                        activeConfig = config
                        isRunning = true
                        NetworkSafety.preferences(this).edit().putBoolean(NetworkSafety.KEY_OWN_VPN, true).apply()
                        monitorBoundWifi()
                        startPacketLoop(descriptor)
                    } else {
                        activeConfig = config
                        synchronized(cache) { cache.evictAll() }
                    }
                    emitStatus()
                    return START_STICKY
                } catch (error: Exception) {
                    emitEvent(mapOf("type" to "error", "code" to ((error as? NetGuardException)?.code ?: "VPN_START_FAILED"), "message" to error.message))
                    shutdown("error", revoked = false)
                    return START_NOT_STICKY
                }
            }
            else -> {
                if (isRunning) emitStatus()
                return if (isRunning) START_STICKY else START_NOT_STICKY
            }
        }
    }

    private fun establishTunnel(): ParcelFileDescriptor? {
        // Pin protection to the audited Wi-Fi network. A null underlying-network set would let
        // Android move excluded DoH traffic to cellular when Wi-Fi drops.
        val wifi = NetworkSafety.requireWifi(this, requireMetadataPermissions = false)
        boundWifi = wifi.network
        val builder = Builder()
            .setSession("NetGuard DNS protection")
            .setMtu(1500)
            .setUnderlyingNetworks(arrayOf(wifi.network))
            .addAddress(CLIENT_VIRTUAL_IPV4, 32)
            .addRoute(VIRTUAL_DNS_IPV4, 32)
            .addDnsServer(VIRTUAL_DNS_IPV4)
        // The app's own DoH connections bypass the tunnel but remain bound to the Wi-Fi above.
        runCatching { builder.addDisallowedApplication(packageName) }
        return try {
            builder.establish()
        } catch (error: Exception) {
            boundWifi = null
            throw error
        }
    }

    private fun monitorBoundWifi() {
        val expected = boundWifi ?: return
        val connectivity = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                if (network != expected) return
                Handler(Looper.getMainLooper()).post {
                    if (isRunning && boundWifi == expected) shutdown("wifi_lost", revoked = false)
                }
            }
        }
        wifiCallback = callback
        runCatching {
            connectivity.registerNetworkCallback(
                NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(),
                callback,
            )
        }
    }

    private fun startPacketLoop(descriptor: ParcelFileDescriptor) {
        vpnInterface = descriptor
        input = FileInputStream(descriptor.fileDescriptor)
        output = FileOutputStream(descriptor.fileDescriptor)
        packetJob = serviceScope.launch(Dispatchers.IO) {
            val buffer = ByteArray(32767)
            try {
                while (isActive && isRunning) {
                    val count = input?.read(buffer) ?: break
                    if (count <= 0) continue
                    try {
                        processIpv4Packet(buffer, count)
                    } catch (_: Exception) {
                        // A malformed packet is dropped without terminating DNS protection.
                    }
                }
            } catch (_: Exception) {
                if (isRunning) {
                    emitEvent(mapOf("type" to "error", "code" to "VPN_TUNNEL_CLOSED", "message" to "The local VPN interface closed."))
                }
            } finally {
                if (isRunning) shutdown("tunnel_closed", revoked = false)
            }
        }
    }

    private fun processIpv4Packet(packet: ByteArray, readCount: Int) {
        if (readCount < 20 || (u8(packet, 0) ushr 4) != 4) return
        val ihl = (u8(packet, 0) and 0x0F) * 4
        if (ihl < 20 || ihl > readCount) return
        val totalLength = u16(packet, 2)
        if (totalLength < ihl || totalLength > readCount) return
        val fragments = u16(packet, 6)
        if ((fragments and 0x3FFF) != 0) return // Fragmented/offset packets are dropped safely; normal DNS fits one datagram.
        val protocol = u8(packet, 9)
        val sourceIp = packet.copyOfRange(12, 16)
        val destinationIp = packet.copyOfRange(16, 20)
        when (protocol) {
            PROTOCOL_UDP -> processUdp(packet, ihl, totalLength, sourceIp, destinationIp)
            PROTOCOL_TCP -> processTcp(packet, ihl, totalLength, sourceIp, destinationIp)
        }
    }

    private fun processUdp(
        packet: ByteArray,
        offset: Int,
        totalLength: Int,
        sourceIp: ByteArray,
        destinationIp: ByteArray,
    ) {
        if (offset + 8 > totalLength) return
        val sourcePort = u16(packet, offset)
        val destinationPort = u16(packet, offset + 2)
        if (destinationPort != 53) return
        val udpLength = u16(packet, offset + 4)
        val dnsLength = udpLength - 8
        if (dnsLength < 12 || offset + udpLength > totalLength) return
        val query = packet.copyOfRange(offset + 8, offset + udpLength)
        val request = UdpRequest(sourceIp, destinationIp, sourcePort, destinationPort)
        handleDnsQuery(query) { response ->
            sendUdpResponse(request, DnsProtocol.truncateForUdp(query, response))
        }
    }

    private fun handleDnsQuery(query: ByteArray, reply: (ByteArray) -> Unit) {
        if (!DnsProtocol.isStandardSingleQuestionQuery(query)) {
            reply(DnsProtocol.buildErrorResponse(query, 1))
            return
        }
        val question = DnsProtocol.firstQuestion(query)
        if (question == null) {
            reply(DnsProtocol.buildErrorResponse(query, 1))
            return
        }
        val config = activeConfig ?: run {
            reply(DnsProtocol.buildErrorResponse(query, 2))
            return
        }
        if (isBlocked(question.name, config)) {
            recordBlocked(question.name)
            reply(DnsProtocol.buildErrorResponse(query, 3))
            return
        }
        val clientId = DnsProtocol.transactionId(query)
        // Include exact question casing and EDNS/DNSSEC bytes without 32-bit hash collisions.
        val cacheVariant = Base64.getEncoder().encodeToString(query.copyOfRange(12, query.size))
        val cacheKey = "${question.name}|${question.type}|${question.dnsClass}|$cacheVariant"
        synchronized(cache) {
            cache.get(cacheKey)?.takeIf { it.expiresAt > System.currentTimeMillis() }?.let { cached ->
                reply(DnsProtocol.withTransactionId(cached.wire, clientId))
                return
            }
        }
        // Acquire before launch so semaphore waiters cannot accumulate without bound.
        if (!querySemaphore.tryAcquire()) {
            reply(DnsProtocol.buildErrorResponse(query, 2))
            return
        }
        serviceScope.launch {
            try {
                val upstreamId = 1 + random.nextInt(65534)
                val response = try {
                    val upstreamQuery = DnsProtocol.withTransactionId(query, upstreamId)
                    val wire = DohClient.queryWire(config.upstreamUrl, upstreamQuery)
                    if (DnsProtocol.transactionId(wire) != upstreamId || !DnsProtocol.matchesFirstQuestion(query, wire)) {
                        throw NetGuardException("DOH_FAILED", "Mismatched upstream DNS response")
                    }
                    val rcode = DnsProtocol.responseCode(wire)
                    if (rcode == 0 || rcode == 3) {
                        val ttl = DnsProtocol.cacheTtlSeconds(wire)
                        synchronized(cache) {
                            cache.put(cacheKey, CachedResponse(wire, System.currentTimeMillis() + ttl * 1000))
                        }
                    }
                    DnsProtocol.withTransactionId(wire, clientId)
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Exception) {
                    DnsProtocol.buildErrorResponse(query, 2)
                }
                if (isRunning) reply(response)
            } finally {
                querySemaphore.release()
            }
        }
    }

    private fun isBlocked(domain: String, config: FilterConfig): Boolean {
        if (matchesRule(domain, config.allowed)) return false
        return matchesRule(domain, config.blocked)
    }

    private fun matchesRule(domain: String, rules: Set<String>): Boolean {
        var candidate: String? = domain
        while (!candidate.isNullOrEmpty()) {
            if (candidate in rules) return true
            val dot = candidate.indexOf('.')
            candidate = if (dot >= 0) candidate.substring(dot + 1) else null
        }
        return false
    }

    private fun sendUdpResponse(request: UdpRequest, dnsResponse: ByteArray) {
        if (dnsResponse.size > 65507) return
        val totalLength = 20 + 8 + dnsResponse.size
        val packet = ByteArray(totalLength)
        writeIpv4Header(packet, totalLength, PROTOCOL_UDP, request.serverIp, request.clientIp)
        val offset = 20
        putU16(packet, offset, request.serverPort)
        putU16(packet, offset + 2, request.clientPort)
        putU16(packet, offset + 4, 8 + dnsResponse.size)
        putU16(packet, offset + 6, 0) // UDP checksum is optional over IPv4.
        System.arraycopy(dnsResponse, 0, packet, offset + 8, dnsResponse.size)
        writePacket(packet)
    }

    private fun processTcp(
        packet: ByteArray,
        ipHeaderLength: Int,
        totalLength: Int,
        sourceIp: ByteArray,
        destinationIp: ByteArray,
    ) {
        if (ipHeaderLength + 20 > totalLength) return
        val sourcePort = u16(packet, ipHeaderLength)
        val destinationPort = u16(packet, ipHeaderLength + 2)
        if (destinationPort != 53) return
        val tcpHeaderLength = (u8(packet, ipHeaderLength + 12) ushr 4) * 4
        if (tcpHeaderLength < 20 || ipHeaderLength + tcpHeaderLength > totalLength) return
        val sequence = u32(packet, ipHeaderLength + 4)
        val acknowledgement = u32(packet, ipHeaderLength + 8)
        val flags = u8(packet, ipHeaderLength + 13)
        val payloadStart = ipHeaderLength + tcpHeaderLength
        val payload = packet.copyOfRange(payloadStart, totalLength)
        val clientIp = ipv4String(sourceIp)
        val serverIp = ipv4String(destinationIp)
        val key = TcpFlowKey(clientIp, sourcePort, serverIp)

        if ((flags and TCP_RST) != 0) {
            tcpFlows.remove(key)
            return
        }
        if ((flags and TCP_SYN) != 0 && (flags and TCP_ACK) == 0) {
            val existing = tcpFlows[key]
            if (existing != null) {
                val duplicateSyn = synchronized(existing) {
                    !existing.established && existing.nextClientSequence == ((sequence + 1) and 0xFFFFFFFFL)
                }
                if (duplicateSyn) {
                    sendTcpSegment(key, existing.synSequence, (sequence + 1) and 0xFFFFFFFFL, TCP_SYN or TCP_ACK, ByteArray(0))
                    return
                }
            }
            if (existing == null && tcpFlows.size >= 512) return
            val initialSequence = random.nextInt(0x3FFFFFFF).toLong() + 1
            val flow = TcpFlow((initialSequence + 1) and 0xFFFFFFFFL, (sequence + 1) and 0xFFFFFFFFL)
            tcpFlows[key] = flow
            sendTcpSegment(key, flow.synSequence, flow.nextClientSequence, TCP_SYN or TCP_ACK, ByteArray(0))
            return
        }
        val flow = tcpFlows[key] ?: return
        synchronized(flow) {
        flow.lastActivity = System.currentTimeMillis()
        if (flow.closing) {
            if ((flags and TCP_FIN) != 0) {
                sendTcpSegment(key, flow.finSequence ?: flow.serverSequence, flow.nextClientSequence, TCP_FIN or TCP_ACK, ByteArray(0))
            } else if ((flags and TCP_ACK) != 0 && acknowledgement == (((flow.finSequence ?: flow.serverSequence) + 1) and 0xFFFFFFFFL)) {
                tcpFlows.remove(key)
            }
            return
        }
        if (!flow.established && (flags and TCP_ACK) != 0 && acknowledgement == flow.serverSequence) {
            flow.established = true
        }
        if (!flow.established) return
        if ((flags and TCP_ACK) != 0) {
            synchronized(flow) {
                flow.unacked.removeAll { segment ->
                    sequenceAcknowledged((segment.sequence + segment.payload.size) and 0xFFFFFFFFL, acknowledgement)
                }
            }
        }
        if (payload.isNotEmpty()) {
            if (sequence != flow.nextClientSequence) {
                // Ask for the missing segment again instead of parsing an out-of-order DNS frame.
                sendTcpSegment(key, flow.serverSequence, flow.nextClientSequence, TCP_ACK, ByteArray(0))
                return
            }
            synchronized(flow) {
                if (flow.received.size() + payload.size > 65537) {
                    tcpFlows.remove(key)
                    return
                }
                flow.received.write(payload)
                flow.nextClientSequence = (flow.nextClientSequence + payload.size) and 0xFFFFFFFFL
            }
            sendTcpSegment(key, flow.serverSequence, flow.nextClientSequence, TCP_ACK, ByteArray(0))
            drainTcpQueries(key, flow)
        }
        if ((flags and TCP_FIN) != 0) {
            val finAt = (sequence + payload.size) and 0xFFFFFFFFL
            if (finAt == flow.nextClientSequence) {
                flow.nextClientSequence = (finAt + 1) and 0xFFFFFFFFL
                val ourFin = flow.serverSequence
                sendTcpSegment(key, ourFin, flow.nextClientSequence, TCP_FIN or TCP_ACK, ByteArray(0))
                flow.serverSequence = (ourFin + 1) and 0xFFFFFFFFL
                flow.finSequence = ourFin
                flow.closing = true
            }
        }
        }
    }

    private fun drainTcpQueries(key: TcpFlowKey, flow: TcpFlow) {
        while (!flow.closing && tcpFlows[key] === flow) {
            val query = synchronized(flow) {
                val bytes = flow.received.toByteArray()
                if (bytes.size < 2) return
                val length = u16(bytes, 0)
                if (length < 12 || length > 65535) {
                    flow.received.reset()
                    return
                }
                if (bytes.size < length + 2) return
                flow.received.reset()
                if (bytes.size > length + 2) flow.received.write(bytes, length + 2, bytes.size - length - 2)
                bytes.copyOfRange(2, length + 2)
            }
            handleDnsQuery(query) { response ->
                val framed = ByteArray(response.size + 2)
                putU16(framed, 0, response.size)
                System.arraycopy(response, 0, framed, 2, response.size)
                synchronized(flow) {
                    if (flow.closing || tcpFlows[key] !== flow) return@synchronized
                    val pendingBytes = flow.unacked.sumOf { it.payload.size }
                    if (flow.unacked.size >= 256 || pendingBytes + framed.size > 262_144) {
                        flow.closing = true
                        tcpFlows.remove(key)
                        return@synchronized
                    }
                    var offset = 0
                    while (offset < framed.size) {
                        val length = minOf(TCP_MAX_PAYLOAD, framed.size - offset)
                        val chunk = framed.copyOfRange(offset, offset + length)
                        val segment = PendingTcpSegment(flow.serverSequence, chunk)
                        flow.serverSequence = (flow.serverSequence + length) and 0xFFFFFFFFL
                        flow.unacked.add(segment)
                        transmitTcpData(key, flow, segment)
                        offset += length
                    }
                }
            }
        }
    }

    private fun transmitTcpData(key: TcpFlowKey, flow: TcpFlow, segment: PendingTcpSegment) {
        segment.sentAt = System.currentTimeMillis()
        sendTcpSegment(key, segment.sequence, flow.nextClientSequence, TCP_PSH or TCP_ACK, segment.payload)
    }

    private suspend fun tcpMaintenanceLoop() {
        while (serviceScope.isActive) {
            delay(500)
            if (!isRunning) continue
            val now = System.currentTimeMillis()
            for ((key, flow) in tcpFlows) {
                val resetSequences = synchronized(flow) {
                    if ((!flow.established && now - flow.lastActivity > 15_000) || now - flow.lastActivity > 120_000) {
                        tcpFlows.remove(key)
                        null
                    } else {
                        var expired = false
                        for (segment in flow.unacked) {
                            if (now - segment.sentAt < 800) continue
                            if (segment.retries >= 5) {
                                expired = true
                                break
                            }
                            segment.retries++
                            transmitTcpData(key, flow, segment)
                        }
                        if (expired) flow.serverSequence to flow.nextClientSequence else null
                    }
                }
                if (resetSequences != null) {
                    sendTcpSegment(key, resetSequences.first, resetSequences.second, TCP_RST or TCP_ACK, ByteArray(0))
                    tcpFlows.remove(key)
                }
            }
        }
    }

    private fun sequenceAcknowledged(endSequence: Long, acknowledgement: Long): Boolean {
        val delta = (acknowledgement - endSequence) and 0xFFFFFFFFL
        return delta < 0x80000000L
    }

    private fun sendTcpSegment(
        key: TcpFlowKey,
        sequence: Long,
        acknowledgement: Long,
        flags: Int,
        payload: ByteArray,
    ) {
        val totalLength = 20 + 20 + payload.size
        val packet = ByteArray(totalLength)
        val sourceIp = ipv4Bytes(key.serverIp)
        val destinationIp = ipv4Bytes(key.clientIp)
        writeIpv4Header(packet, totalLength, PROTOCOL_TCP, sourceIp, destinationIp)
        val offset = 20
        putU16(packet, offset, 53)
        putU16(packet, offset + 2, key.clientPort)
        putU32(packet, offset + 4, sequence)
        putU32(packet, offset + 8, acknowledgement)
        packet[offset + 12] = (5 shl 4).toByte()
        packet[offset + 13] = flags.toByte()
        putU16(packet, offset + 14, 65535)
        putU16(packet, offset + 16, 0)
        putU16(packet, offset + 18, 0)
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, packet, offset + 20, payload.size)
        val checksum = tcpChecksum(sourceIp, destinationIp, packet, offset, 20 + payload.size)
        putU16(packet, offset + 16, checksum)
        writePacket(packet)
    }

    private fun writeIpv4Header(
        packet: ByteArray,
        totalLength: Int,
        protocol: Int,
        sourceIp: ByteArray,
        destinationIp: ByteArray,
    ) {
        packet[0] = 0x45
        packet[1] = 0
        putU16(packet, 2, totalLength)
        putU16(packet, 4, packetId.getAndIncrement().toInt() and 0xFFFF)
        putU16(packet, 6, 0x4000) // Don't fragment locally generated small responses.
        packet[8] = 64
        packet[9] = protocol.toByte()
        putU16(packet, 10, 0)
        System.arraycopy(sourceIp, 0, packet, 12, 4)
        System.arraycopy(destinationIp, 0, packet, 16, 4)
        putU16(packet, 10, internetChecksum(packet, 0, 20))
    }

    private fun tcpChecksum(
        sourceIp: ByteArray,
        destinationIp: ByteArray,
        packet: ByteArray,
        tcpOffset: Int,
        tcpLength: Int,
    ): Int {
        var sum = 0L
        for (index in 0 until 4 step 2) {
            sum += (u8(sourceIp, index) shl 8) or u8(sourceIp, index + 1)
            sum += (u8(destinationIp, index) shl 8) or u8(destinationIp, index + 1)
        }
        sum += PROTOCOL_TCP.toLong() + tcpLength.toLong()
        var cursor = tcpOffset
        val end = tcpOffset + tcpLength
        while (cursor + 1 < end) {
            sum += (u8(packet, cursor) shl 8) or u8(packet, cursor + 1)
            cursor += 2
        }
        if (cursor < end) sum += (u8(packet, cursor) shl 8).toLong()
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFFL) + (sum ushr 16)
        return (sum.inv() and 0xFFFFL).toInt().let { if (it == 0) 0xFFFF else it }
    }

    private fun internetChecksum(bytes: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var cursor = offset
        val end = offset + length
        while (cursor + 1 < end) {
            sum += (u8(bytes, cursor) shl 8) or u8(bytes, cursor + 1)
            cursor += 2
        }
        if (cursor < end) sum += (u8(bytes, cursor) shl 8).toLong()
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFFL) + (sum ushr 16)
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun writePacket(packet: ByteArray) {
        if (!isRunning) return
        synchronized(writeLock) {
            runCatching {
                output?.write(packet)
                output?.flush()
            }
        }
    }

    private fun recordBlocked(domain: String) {
        val total = blockedTotal.incrementAndGet()
        recordBlockedOutbox(this, domain)
        val now = System.currentTimeMillis()
        if (total % 20L == 0L || now - lastNotificationUpdate > 5000) {
            lastNotificationUpdate = now
            NetworkSafety.preferences(this).edit().putLong(KEY_BLOCKED_TOTAL, total).apply()
            runCatching {
                getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, buildNotification())
            }
        }
    }

    private suspend fun flushBlockedLoop() {
        while (serviceScope.isActive) {
            delay(500)
            drainBlockedLogs(this)
        }
    }

    private fun loadConfig(): FilterConfig {
        val prefs = getSharedPreferences(PROTECTION_PREFS, MODE_PRIVATE)
        val upstreamId = prefs.getString("upstream_id", "cloudflare") ?: "cloudflare"
        val custom = prefs.getString("custom_doh_url", null)
        val upstreamUrl = DohClient.resolveUpstream(upstreamId, custom)
        val blocked = readRules(File(filesDir, BLOCKLIST_FILE), 100_000)
        val allowed = readRules(File(filesDir, ALLOWLIST_FILE), 10_000)
        return FilterConfig(upstreamId, upstreamUrl, blocked, allowed)
    }

    private fun readRules(file: File, maximum: Int): Set<String> {
        if (!file.exists()) return emptySet()
        if (file.length() > 8 * 1024 * 1024) return emptySet()
        return file.bufferedReader().useLines { lines ->
            lines.mapNotNull { line ->
                val value = line.substringBefore('#').trim()
                if (value.isEmpty()) null else DnsProtocol.normalizeDomain(value)
            }.take(maximum).toSet()
        }
    }

    private fun startForegroundWithNotification() {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                buildNotification(),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            startForeground(NOTIFICATION_ID, buildNotification())
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = packageManager.getLaunchIntentForPackage(packageName)
            ?: Intent(this, MainActivity::class.java)
        val openPending = PendingIntent.getActivity(
            this,
            4201,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopPending = PendingIntent.getService(
            this,
            4202,
            Intent(this, DnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val arabic = NetworkSafety.preferences(this).getString("notification_language", "ar") == "ar"
        return NotificationCompat.Builder(this, VPN_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(if (arabic) "حماية DNS من NetGuard" else "NetGuard DNS protection")
            .setContentText(
                if (arabic) "التصفية المحلية نشطة • تم حظر ${blockedTotal.get()}" else "Local filter active • ${blockedTotal.get()} blocked",
            )
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPending)
            .addAction(R.drawable.ic_stat_shield, if (arabic) "إيقاف" else "Stop", stopPending)
            .build()
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            VPN_CHANNEL,
            "DNS protection",
            NotificationManager.IMPORTANCE_LOW,
        ).apply { description = "Persistent status for the local-only DNS filter" }
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
    }

    private fun emitStatus() {
        val config = activeConfig
        emitEvent(
            mapOf(
                "type" to "status",
                "running" to isRunning,
                "revoked" to false,
                "blockedTotal" to blockedTotal.get(),
                "upstreamId" to (config?.upstreamId ?: "cloudflare"),
                "ruleCount" to (config?.blocked?.size ?: 0),
            ),
        )
    }

    private fun shutdown(reason: String, revoked: Boolean) {
        synchronized(shutdownLock) {
            if (shuttingDown) return
            shuttingDown = true
        }
        try {
            val wasRunning = isRunning
            isRunning = false
            NetworkSafety.preferences(this).edit()
                .putBoolean(NetworkSafety.KEY_OWN_VPN, false)
                .putLong(KEY_BLOCKED_TOTAL, blockedTotal.get())
                .apply()
            wifiCallback?.let { callback ->
                runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback) }
            }
            wifiCallback = null
            boundWifi = null
            packetJob?.cancel()
            packetJob = null
            runCatching { vpnInterface?.close() }
            vpnInterface = null
            input = null
            output = null
            tcpFlows.clear()
            drainBlockedLogs(this)
            synchronized(cache) { cache.evictAll() }
            if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else {
                @Suppress("DEPRECATION") stopForeground(true)
            }
            stopSelf()
            if (wasRunning || revoked) {
                emitEvent(
                    mapOf(
                        "type" to "status",
                        "running" to false,
                        "revoked" to revoked,
                        "reason" to reason,
                        "blockedTotal" to blockedTotal.get(),
                    ),
                )
            }
        } finally {
            shuttingDown = false
        }
    }

    override fun onRevoke() {
        shutdown("revoked", revoked = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        if (isRunning) shutdown("destroyed", revoked = false)
        serviceScope.cancel()
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.netguard.app.vpn.START"
        const val ACTION_STOP = "com.netguard.app.vpn.STOP"
        const val ACTION_CONFIG = "com.netguard.app.vpn.CONFIG"
        const val VIRTUAL_DNS_IPV4 = "10.8.0.1"
        const val CLIENT_VIRTUAL_IPV4 = "10.8.0.2"
        const val PROTECTION_PREFS = "netguard_protection"
        const val BLOCKLIST_FILE = "dns_filter_blocklist.txt"
        const val ALLOWLIST_FILE = "dns_filter_allowlist.txt"
        const val KEY_BLOCKED_TOTAL = "blocked_total"
        private const val VPN_CHANNEL = "netguard_dns_vpn"
        private const val NOTIFICATION_ID = 4200
        private const val PROTOCOL_UDP = 17
        private const val PROTOCOL_TCP = 6
        private const val TCP_FIN = 0x01
        private const val TCP_SYN = 0x02
        private const val TCP_RST = 0x04
        private const val TCP_PSH = 0x08
        private const val TCP_ACK = 0x10
        private const val TCP_MAX_PAYLOAD = 1400 // Leaves headroom below the 1500-byte TUN MTU.
        private const val OUTBOX_PREFS = "netguard_blocked_outbox"
        private const val OUTBOX_QUEUE = "queue_v1"
        private const val MAX_OUTBOX_DOMAINS = 2000
        private const val MAX_BATCH_DOMAINS = 250
        private val blockedTotal = AtomicLong(0)
        private val outboxLock = Any()
        private val outbox = mutableListOf<BlockedBatch>()
        private var outboxContext: Context? = null
        private var outboxDirty = false
        private var inFlightBatchId: String? = null
        private var inFlightSince = 0L

        private class BlockedBatch(
            val id: String,
            val timestamp: Long,
            val entries: LinkedHashMap<String, Int>,
            var sent: Boolean = false,
        )

        @Volatile var isRunning: Boolean = false
            private set
        @Volatile private var listener: ((Map<String, Any?>) -> Boolean)? = null

        fun setListener(value: ((Map<String, Any?>) -> Boolean)?) {
            listener = value
        }

        fun currentStatus(context: android.content.Context): Map<String, Any?> {
            if (isRunning) {
                val prefs = context.getSharedPreferences(PROTECTION_PREFS, MODE_PRIVATE)
                return mapOf(
                    "running" to true,
                    "revoked" to false,
                    "blockedTotal" to blockedTotal.get(),
                    "upstreamId" to (prefs.getString("upstream_id", "cloudflare") ?: "cloudflare"),
                )
            }
            return mapOf(
                "running" to false,
                "revoked" to false,
                "blockedTotal" to NetworkSafety.preferences(context).getLong(KEY_BLOCKED_TOTAL, blockedTotal.get()),
            )
        }

        fun resetCounter(context: android.content.Context) {
            blockedTotal.set(0)
            NetworkSafety.preferences(context).edit().putLong(KEY_BLOCKED_TOTAL, 0).apply()
        }

        private fun emitEvent(data: Map<String, Any?>): Boolean = listener?.invoke(data) == true

        private fun ensureOutboxLoaded(context: Context) {
            val appContext = context.applicationContext
            if (outboxContext == appContext) return
            outbox.clear()
            outboxDirty = false
            inFlightBatchId = null
            val raw = appContext.getSharedPreferences(OUTBOX_PREFS, Context.MODE_PRIVATE)
                .getString(OUTBOX_QUEUE, null)
            if (!raw.isNullOrBlank() && raw.length <= 2_000_000) {
                runCatching {
                    val array = JSONArray(raw)
                    for (index in 0 until array.length().coerceAtMost(32)) {
                        val item = array.optJSONObject(index) ?: continue
                        val id = item.optString("id").takeIf { it.length in 8..64 } ?: continue
                        val timestamp = item.optLong("timestamp", System.currentTimeMillis())
                        val entries = LinkedHashMap<String, Int>()
                        val rawEntries = item.optJSONArray("entries") ?: continue
                        for (entryIndex in 0 until rawEntries.length().coerceAtMost(MAX_BATCH_DOMAINS)) {
                            val entry = rawEntries.optJSONObject(entryIndex) ?: continue
                            val domain = entry.optString("domain").takeIf {
                                it == DnsProtocol.normalizeDomain(it)
                            } ?: continue
                            val count = entry.optInt("count", 0).coerceIn(1, 1_000_000)
                            if (outbox.sumOf { it.entries.size } + entries.size < MAX_OUTBOX_DOMAINS) {
                                entries[domain] = (entries[domain] ?: 0) + count
                            }
                        }
                        if (entries.isNotEmpty()) outbox.add(BlockedBatch(id, timestamp, entries))
                    }
                }
            }
            outboxContext = appContext
            if (!isRunning) {
                blockedTotal.set(NetworkSafety.preferences(appContext).getLong(KEY_BLOCKED_TOTAL, blockedTotal.get()))
            }
        }

        private fun persistOutbox(context: Context, synchronous: Boolean = false) {
            val array = JSONArray()
            outbox.forEach { batch ->
                val entries = JSONArray()
                batch.entries.forEach { (domain, count) ->
                    entries.put(JSONObject().put("domain", domain).put("count", count))
                }
                array.put(
                    JSONObject()
                        .put("id", batch.id)
                        .put("timestamp", batch.timestamp)
                        .put("entries", entries),
                )
            }
            val editor = context.applicationContext.getSharedPreferences(OUTBOX_PREFS, Context.MODE_PRIVATE)
                .edit().putString(OUTBOX_QUEUE, array.toString())
            if (synchronous) editor.commit() else editor.apply()
        }

        private fun recordBlockedOutbox(context: Context, domain: String) {
            synchronized(outboxLock) {
                ensureOutboxLoaded(context)
                var batch = outbox.lastOrNull()?.takeUnless { it.sent || it.entries.size >= MAX_BATCH_DOMAINS }
                if (batch == null) {
                    if (outbox.sumOf { it.entries.size } >= MAX_OUTBOX_DOMAINS) return
                    batch = BlockedBatch(
                        UUID.randomUUID().toString(),
                        System.currentTimeMillis(),
                        LinkedHashMap(),
                    )
                    outbox.add(batch)
                }
                if (!batch.entries.containsKey(domain) && outbox.sumOf { it.entries.size } >= MAX_OUTBOX_DOMAINS) return
                batch.entries[domain] = ((batch.entries[domain] ?: 0) + 1).coerceAtMost(1_000_000)
                outboxDirty = true
            }
        }

        fun drainBlockedLogs(context: Context) {
            val delivery: Pair<BlockedBatch, Map<String, Any?>> = synchronized(outboxLock) {
                ensureOutboxLoaded(context)
                if (outboxDirty) {
                    persistOutbox(context, synchronous = true)
                    outboxDirty = false
                }
                if (listener == null) return
                val pending = inFlightBatchId
                if (pending != null) {
                    if (android.os.SystemClock.elapsedRealtime() - inFlightSince < 10_000) return
                    // SQLite may have been briefly locked by WorkManager; retry the identical batch ID.
                    outbox.firstOrNull { it.id == pending }?.sent = false
                    inFlightBatchId = null
                }
                val batch = outbox.firstOrNull { !it.sent } ?: return
                batch.sent = true
                inFlightBatchId = batch.id
                inFlightSince = android.os.SystemClock.elapsedRealtime()
                batch to mapOf(
                    "type" to "blockedBatch",
                    "batchId" to batch.id,
                    "timestamp" to batch.timestamp,
                    "entries" to batch.entries.map { (domain, count) ->
                        mapOf<String, Any>("domain" to domain, "count" to count)
                    },
                    "blockedTotal" to blockedTotal.get(),
                )
            }
            if (!emitEvent(delivery.second)) {
                synchronized(outboxLock) {
                    delivery.first.sent = false
                    if (inFlightBatchId == delivery.first.id) inFlightBatchId = null
                }
            }
        }

        fun requeueInFlight(context: Context) {
            synchronized(outboxLock) {
                ensureOutboxLoaded(context)
                val pending = inFlightBatchId ?: return
                outbox.firstOrNull { it.id == pending }?.sent = false
                inFlightBatchId = null
            }
        }

        fun acknowledgeBlockedBatch(context: Context, id: String) {
            if (id.length !in 8..64) return
            synchronized(outboxLock) {
                ensureOutboxLoaded(context)
                outbox.removeAll { it.id == id }
                if (inFlightBatchId == id) inFlightBatchId = null
                persistOutbox(context)
            }
            drainBlockedLogs(context)
        }

        fun clearBlockedOutbox(context: Context) {
            synchronized(outboxLock) {
                outbox.clear()
                outboxDirty = false
                inFlightBatchId = null
                outboxContext = context.applicationContext
                context.applicationContext.getSharedPreferences(OUTBOX_PREFS, Context.MODE_PRIVATE)
                    .edit().clear().commit()
            }
        }

        private fun u8(bytes: ByteArray, offset: Int): Int = bytes[offset].toInt() and 0xFF
        private fun u16(bytes: ByteArray, offset: Int): Int = (u8(bytes, offset) shl 8) or u8(bytes, offset + 1)
        private fun u32(bytes: ByteArray, offset: Int): Long =
            (u8(bytes, offset).toLong() shl 24) or (u8(bytes, offset + 1).toLong() shl 16) or
                (u8(bytes, offset + 2).toLong() shl 8) or u8(bytes, offset + 3).toLong()

        private fun putU16(bytes: ByteArray, offset: Int, value: Int) {
            bytes[offset] = (value ushr 8).toByte()
            bytes[offset + 1] = value.toByte()
        }

        private fun putU32(bytes: ByteArray, offset: Int, value: Long) {
            bytes[offset] = (value ushr 24).toByte()
            bytes[offset + 1] = (value ushr 16).toByte()
            bytes[offset + 2] = (value ushr 8).toByte()
            bytes[offset + 3] = value.toByte()
        }

        private fun ipv4String(bytes: ByteArray): String =
            "${u8(bytes, 0)}.${u8(bytes, 1)}.${u8(bytes, 2)}.${u8(bytes, 3)}"

        private fun ipv4Bytes(value: String): ByteArray =
            value.split('.').map { it.toInt().toByte() }.toByteArray()
    }
}
