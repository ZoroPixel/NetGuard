package com.netguard.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.AtomicFile
import androidx.core.content.ContextCompat
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.PluginRegistry
import java.io.File
import java.io.FileOutputStream

class ProtectionPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, EventChannel.StreamHandler,
    ActivityAware, PluginRegistry.ActivityResultListener {
    private lateinit var context: Context
    private var flutterAssets: io.flutter.embedding.engine.plugins.FlutterPlugin.FlutterAssets? = null
    private var activity: Activity? = null
    private var methodChannel: MethodChannel? = null
    private var eventChannel: EventChannel? = null
    private var eventSink: EventChannel.EventSink? = null
    private var pendingPrepareResult: MethodChannel.Result? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        flutterAssets = binding.flutterAssets
        methodChannel = MethodChannel(binding.binaryMessenger, "netguard/protection").also {
            it.setMethodCallHandler(this)
        }
        eventChannel = EventChannel(binding.binaryMessenger, "netguard/protection_events").also {
            it.setStreamHandler(this)
        }
        DnsVpnService.setListener { data ->
            val currentSink = eventSink ?: return@setListener false
            mainHandler.post { currentSink.success(data) }
            true
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        DnsVpnService.requeueInFlight(context)
        DnsVpnService.setListener(null)
        methodChannel?.setMethodCallHandler(null)
        eventChannel?.setStreamHandler(null)
        methodChannel = null
        eventChannel = null
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
        events?.success(DnsVpnService.currentStatus(context) + mapOf("type" to "status"))
        DnsVpnService.drainBlockedLogs(context)
    }

    override fun onCancel(arguments: Any?) {
        eventSink = null
        DnsVpnService.requeueInFlight(context)
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
        binding.addActivityResultListener(this)
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        onAttachedToActivity(binding)
    }

    override fun onDetachedFromActivity() {
        activity = null
        pendingPrepareResult?.error("ACTIVITY_DETACHED", "VPN consent activity closed.", null)
        pendingPrepareResult = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getStatus" -> result.success(
                DnsVpnService.currentStatus(context) + mapOf("vpnConflict" to hasOtherVpn()),
            )
            "prepareVpn" -> prepareVpn(result)
            "updateFilterConfig" -> {
                try {
                    NetworkSafety.requireConsent(context)
                    val summary = updateFilterConfig(call)
                    if (DnsVpnService.isRunning) {
                        context.startService(Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_CONFIG))
                    }
                    result.success(summary)
                } catch (error: Exception) {
                    result.error((error as? NetGuardException)?.code ?: "FILTER_CONFIG_FAILED", error.message, null)
                }
            }
            "startVpn" -> {
                try {
                    NetworkSafety.requireConsent(context)
                    if (hasOtherVpn()) {
                        throw NetGuardException("VPN_ALREADY_ACTIVE", "Disconnect the other VPN before enabling NetGuard DNS protection.")
                    }
                    if (VpnService.prepare(context) != null) {
                        throw NetGuardException("VPN_PERMISSION_REQUIRED", "Android VPN permission must be accepted first.")
                    }
                    ensureStarterRules()
                    ContextCompat.startForegroundService(
                        context,
                        Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_START),
                    )
                    result.success(mapOf("requested" to true))
                } catch (error: Exception) {
                    result.error((error as? NetGuardException)?.code ?: "VPN_START_FAILED", error.message, null)
                }
            }
            "stopVpn" -> {
                if (DnsVpnService.isRunning) {
                    context.startService(Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
                } else {
                    NetworkSafety.preferences(context).edit().putBoolean(NetworkSafety.KEY_OWN_VPN, false).apply()
                }
                result.success(true)
            }
            "ackBlockedBatch" -> {
                DnsVpnService.acknowledgeBlockedBatch(context, call.argument<String>("batchId").orEmpty())
                result.success(true)
            }
            "resetBlockedCounter" -> {
                DnsVpnService.resetCounter(context)
                mainHandler.post { eventSink?.success(DnsVpnService.currentStatus(context) + mapOf("type" to "status")) }
                result.success(true)
            }
            "clearProtectionData" -> {
                if (DnsVpnService.isRunning) {
                    context.startService(Intent(context, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
                }
                File(context.filesDir, DnsVpnService.BLOCKLIST_FILE).delete()
                File(context.filesDir, DnsVpnService.ALLOWLIST_FILE).delete()
                context.getSharedPreferences(DnsVpnService.PROTECTION_PREFS, Context.MODE_PRIVATE).edit().clear().apply()
                DnsVpnService.clearBlockedOutbox(context)
                DnsVpnService.resetCounter(context)
                result.success(true)
            }
            "openVpnSettings" -> {
                runCatching {
                    context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }
                result.success(true)
            }
            else -> result.notImplemented()
        }
    }

    private fun prepareVpn(result: MethodChannel.Result) {
        try {
            NetworkSafety.requireConsent(context)
            if (hasOtherVpn()) {
                result.error("VPN_ALREADY_ACTIVE", "Another VPN is already active.", null)
                return
            }
            val intent = VpnService.prepare(context)
            if (intent == null) {
                result.success(mapOf("prepared" to true))
                return
            }
            val currentActivity = activity
            if (currentActivity == null) {
                result.error("ACTIVITY_UNAVAILABLE", "Open NetGuard to approve Android VPN access.", null)
                return
            }
            if (pendingPrepareResult != null) {
                result.error("VPN_REQUEST_BUSY", "The Android VPN consent dialog is already open.", null)
                return
            }
            pendingPrepareResult = result
            currentActivity.startActivityForResult(intent, VPN_REQUEST_CODE)
        } catch (error: Exception) {
            result.error((error as? NetGuardException)?.code ?: "VPN_PREPARE_FAILED", error.message, null)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != VPN_REQUEST_CODE) return false
        val accepted = resultCode == Activity.RESULT_OK
        pendingPrepareResult?.success(mapOf("prepared" to accepted))
        pendingPrepareResult = null
        return true
    }

    private fun hasOtherVpn(): Boolean {
        if (DnsVpnService.isRunning) return false
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        return connectivity?.allNetworks?.any { network ->
            connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        } == true
    }

    private fun updateFilterConfig(call: MethodCall): Map<String, Any?> {
        val upstreamId = call.argument<String>("upstreamId") ?: "cloudflare"
        val customUrl = call.argument<String>("customDohUrl")
        val upstreamUrl = DohClient.resolveUpstream(upstreamId, customUrl)
        val blockedInput = call.argument<List<String>>("blockedDomains").orEmpty()
        val allowInput = call.argument<List<String>>("allowlistDomains").orEmpty()
        if (blockedInput.size > 100_000 || allowInput.size > 10_000) {
            throw NetGuardException("TOO_MANY_RULES", "Rule limit exceeded (100,000 block / 10,000 allow).")
        }
        val blocked = blockedInput.mapNotNull(DnsProtocol::normalizeDomain).toSet()
        val allowed = allowInput.mapNotNull(DnsProtocol::normalizeDomain).toSet()
        writeRules(File(context.filesDir, DnsVpnService.BLOCKLIST_FILE), blocked)
        writeRules(File(context.filesDir, DnsVpnService.ALLOWLIST_FILE), allowed)
        context.getSharedPreferences(DnsVpnService.PROTECTION_PREFS, Context.MODE_PRIVATE).edit()
            .putString("upstream_id", upstreamId)
            .putString("custom_doh_url", if (upstreamId == "custom") upstreamUrl else null)
            .apply()
        NetworkSafety.preferences(context).edit()
            .putString("notification_language", call.argument<String>("languageCode") ?: "ar")
            .apply()
        return mapOf(
            "blockedRules" to blocked.size,
            "allowlistRules" to allowed.size,
            "upstreamId" to upstreamId,
        )
    }

    private fun ensureStarterRules() {
        val blockFile = File(context.filesDir, DnsVpnService.BLOCKLIST_FILE)
        if (blockFile.exists()) return
        val assets = flutterAssets ?: return
        val lookup = assets.getAssetFilePathByName("assets/data/dns_blocklist.txt")
        val rules = context.assets.open(lookup).bufferedReader().useLines { lines ->
            lines.mapNotNull { line ->
                val value = line.substringBefore('#').trim()
                if (value.isEmpty()) null else DnsProtocol.normalizeDomain(value)
            }.toSet()
        }
        writeRules(blockFile, rules)
        if (!File(context.filesDir, DnsVpnService.ALLOWLIST_FILE).exists()) {
            writeRules(File(context.filesDir, DnsVpnService.ALLOWLIST_FILE), emptySet())
        }
    }

    private fun writeRules(file: File, rules: Set<String>) {
        val atomic = AtomicFile(file)
        var stream: FileOutputStream? = null
        try {
            val output = atomic.startWrite()
            stream = output
            val writer = output.bufferedWriter()
            rules.sorted().forEach { domain ->
                writer.write(domain)
                writer.newLine()
            }
            writer.flush()
            atomic.finishWrite(output)
            stream = null
        } catch (error: Exception) {
            atomic.failWrite(stream)
            throw error
        }
    }

    companion object {
        private const val VPN_REQUEST_CODE = 4400
    }
}
