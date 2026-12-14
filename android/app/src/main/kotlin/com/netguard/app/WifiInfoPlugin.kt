package com.netguard.app

import android.content.Context
import android.content.Intent
import android.location.LocationManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.coroutineContext

class WifiInfoPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, EventChannel.StreamHandler {
    private lateinit var context: Context
    private var methodChannel: MethodChannel? = null
    private var eventChannel: EventChannel? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val jobs = ConcurrentHashMap<String, kotlinx.coroutines.Job>()
    @Volatile private var eventSink: EventChannel.EventSink? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        methodChannel = MethodChannel(binding.binaryMessenger, "netguard/wifi").also {
            it.setMethodCallHandler(this)
        }
        eventChannel = EventChannel(binding.binaryMessenger, "netguard/wifi_events").also {
            it.setStreamHandler(this)
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        jobs.values.forEach { it.cancel() }
        jobs.clear()
        scope.cancel()
        methodChannel?.setMethodCallHandler(null)
        eventChannel?.setStreamHandler(null)
        methodChannel = null
        eventChannel = null
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
    }

    override fun onCancel(arguments: Any?) {
        eventSink = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getAndroidInfo" -> result.success(mapOf("sdkInt" to Build.VERSION.SDK_INT))
            "getCurrentNetwork" -> scope.launch {
                try {
                    val wifi = NetworkSafety.requireWifi(context, requireMetadataPermissions = false)
                    val limited = runCatching {
                        NetworkSafety.requireMetadataAccess(context)
                        false
                    }.getOrDefault(true)
                    success(result, wifi.snapshot.toMap() + mapOf("metadataLimited" to limited))
                } catch (error: Exception) {
                    failure(result, error)
                }
            }
            "preflightScan" -> scope.launch {
                try {
                    val wifi = NetworkSafety.requireWifi(context, requireMetadataPermissions = true)
                    success(result, wifi.snapshot.toMap() + mapOf("metadataLimited" to false))
                } catch (error: Exception) {
                    failure(result, error)
                }
            }
            "startWifiAudit" -> {
                val scanId = call.argument<String>("scanId")
                if (scanId.isNullOrBlank() || scanId.length > 80) {
                    result.error("INVALID_ARGUMENT", "A valid scanId is required", null)
                    return
                }
                if (jobs.values.any { it.isActive }) {
                    result.error("SCAN_IN_PROGRESS", "Cancel or wait for the current Wi-Fi audit.", null)
                    return
                }
                try {
                    NetworkSafety.requireConsent(context)
                } catch (error: NetGuardException) {
                    failure(result, error)
                    return
                }
                if (!ScanArbiter.tryAcquire("wifi")) {
                    failure(result, ScanArbiter.busyException())
                    return
                }
                lateinit var job: Job
                job = scope.launch(start = CoroutineStart.LAZY) {
                    try {
                        val wifi = NetworkSafety.requireWifi(context, requireMetadataPermissions = true)
                        val audit = performAudit(wifi, scanId)
                        emit(mapOf("event" to "complete", "scanId" to scanId, "audit" to audit.first, "checks" to audit.second.map(AuditCheck::toMap)))
                    } catch (error: kotlinx.coroutines.CancellationException) {
                        emit(mapOf("event" to "complete", "scanId" to scanId, "cancelled" to true))
                    } catch (error: Exception) {
                        emit(mapOf("event" to "error", "scanId" to scanId, "code" to ((error as? NetGuardException)?.code ?: "WIFI_AUDIT_FAILED"), "message" to (error.message ?: "Wi-Fi audit failed")))
                    } finally {
                        jobs.remove(scanId, job)
                    }
                }
                // Completion runs exactly once even if cancellation races with LAZY start.
                job.invokeOnCompletion { ScanArbiter.release() }
                jobs[scanId] = job
                job.start()
                result.success(scanId)
            }
            "cancelWifiAudit" -> {
                val scanId = call.argument<String>("scanId")
                jobs.remove(scanId)?.cancel()
                result.success(true)
            }
            "openLocationSettings" -> {
                runCatching {
                    context.startActivity(
                        Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    )
                }
                result.success(true)
            }
            else -> result.notImplemented()
        }
    }

    internal fun cancelAllAudits() {
        jobs.values.forEach { it.cancel() }
        // Jobs remove themselves and release ScanArbiter from their completion handlers.
    }

    private suspend fun performAudit(wifi: WifiContext, scanId: String): Pair<Map<String, Any?>, List<AuditCheck>> {
        emit(mapOf("event" to "start", "scanId" to scanId, "total" to 5))
        val manager = context.getSystemService(WifiManager::class.java)
            ?: throw NetGuardException("WIFI_UNAVAILABLE", "Wi-Fi service is unavailable.")
        val freshRequested = try {
            @Suppress("DEPRECATION")
            manager.startScan()
        } catch (_: SecurityException) {
            false
        }
        emit(mapOf("event" to "progress", "scanId" to scanId, "completed" to 1, "total" to 5, "stage" to "scan_results"))
        // Android may throttle startScan; cached ScanResults remain a valid informational fallback.
        kotlinx.coroutines.delay(if (freshRequested) 900 else 100)
        coroutineContext.ensureActive()
        val scanResults = try {
            @Suppress("DEPRECATION")
            manager.scanResults ?: emptyList()
        } catch (error: SecurityException) {
            throw NetGuardException("LOCATION_PERMISSION_REQUIRED", error.message ?: "Wi-Fi scan permission denied")
        }
        coroutineContext.ensureActive()

        val aps = scanResults.map { result -> apToMap(result, wifi.snapshot.bssid) }
            .sortedByDescending { it["rssi"] as Int }
        val current = scanResults.firstOrNull { it.BSSID?.uppercase(Locale.US) == wifi.snapshot.bssid }
            ?: scanResults.firstOrNull { it.SSID == wifi.snapshot.ssid && wifi.snapshot.ssid != null }
        val capabilities = current?.capabilities
        val encryption = if (capabilities != null) NetworkSafety.securityFromCapabilities(capabilities) else wifi.snapshot.encryption
        val grade = gradeEncryption(encryption, capabilities)
        val encryptionCheck = encryptionAudit(encryption, grade, capabilities)
        emit(mapOf("event" to "check", "scanId" to scanId, "check" to encryptionCheck.toMap()))
        emit(mapOf("event" to "progress", "scanId" to scanId, "completed" to 2, "total" to 5, "stage" to "encryption"))

        val wpsDetected = capabilities?.contains("WPS", ignoreCase = true)
        val wpsCheck = when (wpsDetected) {
            true -> AuditCheck("wifi.wps", "warn", "high", mapOf("wpsDetected" to true))
            false -> AuditCheck("wifi.wps", "pass", "none", mapOf("wpsDetected" to false))
            null -> AuditCheck("wifi.wps", "warn", "low", mapOf("wpsDetected" to null, "inconclusive" to true))
        }
        emit(mapOf("event" to "check", "scanId" to scanId, "check" to wpsCheck.toMap()))
        emit(mapOf("event" to "progress", "scanId" to scanId, "completed" to 3, "total" to 5, "stage" to "wps"))

        val twins = evilTwinHint(scanResults, wifi.snapshot.ssid)
        emit(mapOf("event" to "check", "scanId" to scanId, "check" to twins.toMap()))

        val weak = aps.filter {
            when (it["security"] as? String) {
                "Open", "WEP", "WPA" -> true
                else -> false
            }
        }
        val weakCheck = AuditCheck(
            "wifi.weak_nearby",
            if (weak.isEmpty()) "pass" else "warn",
            "info",
            mapOf("count" to weak.size, "networks" to weak.take(30)),
        )
        emit(mapOf("event" to "check", "scanId" to scanId, "check" to weakCheck.toMap()))
        emit(mapOf("event" to "progress", "scanId" to scanId, "completed" to 4, "total" to 5, "stage" to "nearby"))

        val byChannel = scanResults.groupBy { NetworkSafety.frequencyToChannel(it.frequency) }
            .filterKeys { it > 0 }
            .map { (channel, networks) ->
                mapOf(
                    "channel" to channel,
                    "count" to networks.size,
                    "band" to NetworkSafety.frequencyToBand(networks.first().frequency),
                )
            }.sortedWith(compareBy({ it["band"] as String }, { it["channel"] as Int }))
        val currentChannel = NetworkSafety.frequencyToChannel(current?.frequency ?: wifi.snapshot.frequencyMhz)
        val congestionCheck = AuditCheck(
            "wifi.channel_congestion", "pass", "info",
            mapOf(
                "channels" to byChannel,
                "currentChannel" to currentChannel,
                "recommended24GHzChannels" to listOf(1, 6, 11),
                "nearbyApCount" to aps.size,
                "freshScanRequested" to freshRequested,
            ),
        )
        emit(mapOf("event" to "check", "scanId" to scanId, "check" to congestionCheck.toMap()))
        emit(mapOf("event" to "progress", "scanId" to scanId, "completed" to 5, "total" to 5, "stage" to "complete"))
        coroutineContext.ensureActive()

        val audit = mapOf(
            "encryption" to encryption,
            "grade" to grade,
            "wpsDetected" to wpsDetected,
            "freshScanRequested" to freshRequested,
            "currentChannel" to currentChannel,
            "nearby" to aps.take(80),
            "channels" to byChannel,
        )
        return audit to listOf(encryptionCheck, wpsCheck, twins, weakCheck, congestionCheck)
    }

    private fun apToMap(result: ScanResult, connectedBssid: String?): Map<String, Any?> {
        val bssid = result.BSSID?.uppercase(Locale.US)
        val capabilities = result.capabilities.orEmpty()
        return mapOf(
            "ssid" to result.SSID?.takeIf { it.isNotBlank() },
            "bssid" to bssid,
            "rssi" to result.level,
            "frequencyMhz" to result.frequency,
            "channel" to NetworkSafety.frequencyToChannel(result.frequency),
            "band" to NetworkSafety.frequencyToBand(result.frequency),
            "security" to NetworkSafety.securityFromCapabilities(capabilities),
            "wps" to capabilities.contains("WPS", ignoreCase = true),
            "connected" to (bssid != null && bssid == connectedBssid),
            "capabilities" to capabilities.take(240),
        )
    }

    private fun gradeEncryption(encryption: String, capabilities: String?): String {
        val caps = capabilities?.uppercase(Locale.US).orEmpty()
        return when {
            encryption == "Open" || encryption == "WEP" -> "F"
            encryption == "WPA" -> "D"
            encryption.contains("WPA3") -> "A"
            caps.contains("WPA-PSK") && caps.contains("RSN-PSK") -> "C"
            encryption.contains("WPA2") -> "B"
            encryption == "OWE" -> "B"
            else -> "C"
        }
    }

    private fun encryptionAudit(encryption: String, grade: String, capabilities: String?): AuditCheck {
        val mixed = capabilities?.uppercase(Locale.US)?.let { it.contains("WPA-PSK") && it.contains("RSN-PSK") } == true
        val insecure = encryption == "Open" || encryption == "WEP" || encryption == "WPA"
        return AuditCheck(
            "wifi.encryption",
            if (insecure) "fail" else if (mixed || encryption == "Unknown" || encryption == "WPA/WPA2") "warn" else "pass",
            if (encryption == "Open" || encryption == "WEP") "critical" else if (encryption == "WPA") "high" else if (mixed) "medium" else "none",
            mapOf("encryption" to encryption, "grade" to grade, "mixedWpaTransition" to mixed),
        )
    }

    private fun evilTwinHint(results: List<ScanResult>, connectedSsid: String?): AuditCheck {
        if (connectedSsid.isNullOrBlank()) {
            return AuditCheck("wifi.evil_twin", "warn", "low", mapOf("reason" to "ssid_unavailable"))
        }
        val matching = results.filter { it.SSID == connectedSsid }
        val securityTypes = matching.map { NetworkSafety.securityFromCapabilities(it.capabilities) }.distinct()
        val ouiGroups = matching.mapNotNull { ap ->
            val bssid = ap.BSSID?.uppercase(Locale.US) ?: return@mapNotNull null
            val secondNibble = bssid.getOrNull(1) ?: return@mapNotNull null
            // Ignore locally administered/randomized BSSIDs when comparing hardware prefixes.
            if (secondNibble in listOf('2', '6', 'A', 'E')) null else bssid.split(':').take(3).joinToString(":")
        }.distinct()
        val differentSecurity = securityTypes.size > 1
        val suspiciousVendors = ouiGroups.size > 1 && matching.size > 1 && matching.map { it.level }.let { levels ->
            (levels.max() - levels.min()) <= 30
        }
        val suspicious = differentSecurity || suspiciousVendors
        return AuditCheck(
            "wifi.evil_twin",
            if (suspicious) "warn" else "pass",
            if (differentSecurity) "high" else if (suspiciousVendors) "medium" else "none",
            mapOf(
                "ssid" to connectedSsid,
                "apCount" to matching.size,
                "bssids" to matching.mapNotNull { it.BSSID }.distinct(),
                "securityTypes" to securityTypes,
                "differentHardwarePrefixes" to (ouiGroups.size > 1),
                "differentSecurity" to differentSecurity,
                "possibleLegitimateMesh" to true,
            ),
        )
    }

    private fun emit(data: Map<String, Any?>) {
        mainHandler.post { eventSink?.success(data) }
    }

    private fun success(result: MethodChannel.Result, value: Any?) {
        mainHandler.post { result.success(value) }
    }

    private fun failure(result: MethodChannel.Result, error: Exception) {
        val guarded = error as? NetGuardException
        mainHandler.post { result.error(guarded?.code ?: "WIFI_INFO_FAILED", error.message, null) }
    }
}
