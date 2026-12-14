package com.netguard.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.Operation
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal object ScanArbiter {
    private val busy = AtomicBoolean(false)
    @Volatile private var owner: String? = null

    fun tryAcquire(owner: String = "scanner"): Boolean {
        if (!busy.compareAndSet(false, true)) return false
        this.owner = owner
        return true
    }

    fun busyException(): NetGuardException = if (owner == "worker") {
        NetGuardException("BACKGROUND_SCAN_BUSY", "A background check is finishing; try again shortly.")
    } else {
        NetGuardException("SCAN_IN_PROGRESS", "Another audit is active; cancel it or wait for it to finish.")
    }

    fun release() {
        owner = null
        busy.set(false)
    }
}

class ScannerPlugin(
    private val cancelPeerAudits: () -> Unit = {},
) : FlutterPlugin, MethodChannel.MethodCallHandler, EventChannel.StreamHandler {
    private lateinit var context: Context
    private lateinit var scanner: NetworkScanner
    private lateinit var routerAuditor: RouterSecurityAuditor
    private lateinit var internetAuditor: InternetAuditor
    private var methodChannel: MethodChannel? = null
    private var eventChannel: EventChannel? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val operations = ConcurrentHashMap<String, ScanOperation>()
    @Volatile private var eventSink: EventChannel.EventSink? = null
    @Volatile private var tuning = ScanTuning()

    private data class ScanOperation(val job: Job, val control: ScanControl, val kind: String)

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        val assetLoader: (String) -> ByteArray = { path ->
            val lookup = binding.flutterAssets.getAssetFilePathByName(path)
            context.assets.open(lookup).use { it.readBytes() }
        }
        scanner = NetworkScanner(context)
        routerAuditor = RouterSecurityAuditor(context, scanner, assetLoader)
        internetAuditor = InternetAuditor(context, assetLoader)
        methodChannel = MethodChannel(binding.binaryMessenger, "netguard/scanner").also {
            it.setMethodCallHandler(this)
        }
        eventChannel = EventChannel(binding.binaryMessenger, "netguard/scan_events").also {
            it.setStreamHandler(this)
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        operations.values.forEach { it.control.cancel(); it.job.cancel() }
        operations.clear()
        // Each operation releases ScanArbiter in its own finally block. Releasing here could
        // unlock a WorkManager scan that outlives a recreated Flutter engine.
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
            "configureSafety" -> {
                val accepted = call.argument<Boolean>("consentAccepted") ?: false
                val concurrency = (call.argument<Int>("concurrency") ?: 50).coerceIn(1, 100)
                val timeoutMs = (call.argument<Int>("timeoutMs") ?: 1000).coerceIn(250, 5000)
                tuning = ScanTuning(concurrency, timeoutMs)
                NetworkSafety.setConsent(context, accepted)
                NetworkSafety.preferences(context).edit()
                    .putInt("scan_concurrency", concurrency)
                    .putInt("scan_timeout_ms", timeoutMs)
                    .putString("notification_language", call.argument<String>("languageCode") ?: "ar")
                    .apply()
                if (!accepted) cancelAllOperations()
                result.success(true)
            }
            "startDeviceScan" -> startOperation(call, result, "devices") { scanId, control, emit ->
                val wifi = NetworkSafety.requireWifi(context)
                val devices = scanner.discoverDevices(wifi, tuning, control, emit)
                mapOf("found" to devices.size, "devices" to devices)
            }
            "startPortScan" -> startOperation(call, result, "ports") { scanId, control, emit ->
                val wifi = NetworkSafety.requireWifi(context)
                val target = call.argument<String>("targetIp")
                    ?: throw NetGuardException("INVALID_TARGET", "A numeric target IP is required.")
                val ports = resolvePorts(call)
                val open = scanner.scanPorts(wifi, target, ports, tuning, control, emit)
                mapOf(
                    "found" to open.size,
                    "openPorts" to open.map(OpenTcpPort::toMap),
                    "target" to target,
                    "scannedPorts" to ports.distinct().sorted(),
                )
            }
            "startRouterCheck" -> startOperation(call, result, "router") { _, control, emit ->
                val wifi = NetworkSafety.requireWifi(context)
                val checks = routerAuditor.runBaseAudit(wifi, tuning, control, emit)
                mapOf("checks" to checks.map(AuditCheck::toMap))
            }
            "startDefaultCredentialCheck" -> startOperation(call, result, "credentials") { _, control, emit ->
                val wifi = NetworkSafety.requireWifi(context)
                val confirmation = call.argument<String>("confirmation").orEmpty()
                val check = routerAuditor.runDefaultCredentialCheck(wifi, confirmation, control, emit)
                // Also emit here so early/inconclusive returns follow the same stream contract.
                emit("check", mapOf("check" to check.toMap()))
                mapOf("checks" to listOf(check.toMap()))
            }
            "startDnsAudit" -> startOperation(call, result, "dns") { _, control, emit ->
                val wifi = NetworkSafety.requireWifi(context)
                val checks = internetAuditor.runAudit(wifi, control, emit)
                mapOf("checks" to checks.map(AuditCheck::toMap))
            }
            "cancelScan" -> {
                val scanId = call.argument<String>("scanId")
                operations.remove(scanId)?.let {
                    it.control.cancel()
                    it.job.cancel()
                }
                result.success(true)
            }
            "setBackgroundMonitoring" -> {
                val enabled = call.argument<Boolean>("enabled") ?: false
                val notifications = call.argument<Boolean>("notifications") ?: true
                val databasePath = call.argument<String>("databasePath")
                val prefs = NetworkSafety.preferences(context)
                if (enabled && databasePath.isNullOrBlank()) {
                    result.error("INVALID_ARGUMENT", "databasePath is required for background monitoring", null)
                    return
                }
                val wasEnabled = prefs.getBoolean("background_monitoring", false)
                prefs.edit()
                    .putBoolean("background_monitoring", enabled)
                    .putBoolean(NetworkSafety.KEY_NOTIFICATIONS, notifications)
                    .putString("notification_language", call.argument<String>("languageCode") ?: "ar")
                    .apply()
                if (enabled) prefs.edit().putString(NetworkSafety.KEY_DATABASE_PATH, databasePath).apply()
                scope.launch {
                    try {
                        val operation = if (enabled) {
                            scheduleBackgroundMonitor()
                        } else {
                            WorkManager.getInstance(context).cancelUniqueWork(DeviceMonitorWorker.UNIQUE_WORK)
                        }
                        // Do not report the setting as applied until WorkManager accepts scheduling
                        // or has actually stopped an in-flight CoroutineWorker.
                        operation.awaitCompletion()
                        success(result, true)
                    } catch (error: CancellationException) {
                        throw error
                    } catch (error: Exception) {
                        prefs.edit().putBoolean("background_monitoring", wasEnabled).apply()
                        if (enabled) WorkManager.getInstance(context).cancelUniqueWork(DeviceMonitorWorker.UNIQUE_WORK)
                        failure(result, error)
                    }
                }
            }
            "clearNativeData" -> {
                cancelAllOperations()
                cancelPeerAudits()
                val workCancellation = WorkManager.getInstance(context).cancelUniqueWork(DeviceMonitorWorker.UNIQUE_WORK)
                scope.launch {
                    try {
                        workCancellation.awaitCompletion()
                    } catch (error: CancellationException) {
                        throw error
                    } catch (error: Exception) {
                        failure(result, error)
                        return@launch
                    }
                    val deadline = android.os.SystemClock.elapsedRealtime() + 6000
                    var acquired = ScanArbiter.tryAcquire()
                    while (!acquired && android.os.SystemClock.elapsedRealtime() < deadline) {
                        kotlinx.coroutines.delay(50)
                        acquired = ScanArbiter.tryAcquire()
                    }
                    if (!acquired) {
                        mainHandler.post { result.error("SCAN_IN_PROGRESS", "Wait for the background worker to stop, then retry.", null) }
                        return@launch
                    }
                    try {
                        NetworkSafety.preferences(context).edit().clear().commit()
                        mainHandler.post { result.success(true) }
                    } finally {
                        ScanArbiter.release()
                    }
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun startOperation(
        call: MethodCall,
        result: MethodChannel.Result,
        kind: String,
        block: suspend (
            scanId: String,
            control: ScanControl,
            emit: suspend (String, Map<String, Any?>) -> Unit,
        ) -> Map<String, Any?>,
    ) {
        val scanId = call.argument<String>("scanId")
        if (scanId.isNullOrBlank() || scanId.length > 80) {
            result.error("INVALID_ARGUMENT", "A valid scanId is required", null)
            return
        }
        if (operations.values.any { it.job.isActive }) {
            result.error("SCAN_IN_PROGRESS", "Cancel or wait for the current scan before starting another.", null)
            return
        }
        val prefs = NetworkSafety.preferences(context)
        tuning = ScanTuning(
            prefs.getInt("scan_concurrency", tuning.safeConcurrency),
            prefs.getInt("scan_timeout_ms", tuning.safeTimeoutMs),
        )
        val control = ScanControl()
        val startedAt = System.currentTimeMillis()
        lateinit var job: Job
        job = scope.launch(start = CoroutineStart.LAZY) {
            var acquired = false
            try {
                acquired = ScanArbiter.tryAcquire()
                if (!acquired) throw ScanArbiter.busyException()
                val emit: suspend (String, Map<String, Any?>) -> Unit = { event, data ->
                    emit(scanId, kind, event, data)
                }
                val summary = block(scanId, control, emit)
                // Some blocking socket helpers return null on cancellation; never report those as complete.
                currentCoroutineContext().ensureActive()
                control.check()
                emit(
                    scanId,
                    kind,
                    "complete",
                    summary + mapOf(
                        "cancelled" to false,
                        "durationMs" to (System.currentTimeMillis() - startedAt),
                    ),
                )
            } catch (_: CancellationException) {
                emit(scanId, kind, "complete", mapOf("cancelled" to true, "durationMs" to (System.currentTimeMillis() - startedAt)))
            } catch (error: Exception) {
                val guarded = error as? NetGuardException
                emit(
                    scanId,
                    kind,
                    "error",
                    mapOf(
                        "code" to (guarded?.code ?: "SCAN_FAILED"),
                        "message" to (error.message ?: "The scan could not be completed."),
                    ),
                )
            } finally {
                if (acquired) ScanArbiter.release()
                operations.remove(scanId)
            }
        }
        operations[scanId] = ScanOperation(job, control, kind)
        job.start()
        result.success(scanId)
    }

    private fun resolvePorts(call: MethodCall): List<Int> {
        return when (call.argument<String>("mode") ?: "quick") {
            "quick" -> PortCatalog.quickPorts
            "standard" -> PortCatalog.standardPorts
            "custom" -> {
                val start = call.argument<Int>("startPort") ?: 1
                val end = call.argument<Int>("endPort") ?: 1024
                if (start !in 1..65535 || end !in 1..65535 || start > end) {
                    throw NetGuardException("INVALID_PORT_RANGE", "Custom ports must be between 1 and 65535 with start <= end.")
                }
                (start..end).toList()
            }
            else -> throw NetGuardException("INVALID_SCAN_MODE", "Unknown port scan mode.")
        }
    }

    private fun scheduleBackgroundMonitor(): Operation {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.UNMETERED)
            .setRequiresBatteryNotLow(true)
            .build()
        val request = PeriodicWorkRequestBuilder<DeviceMonitorWorker>(15, TimeUnit.MINUTES)
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
            .build()
        return WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            DeviceMonitorWorker.UNIQUE_WORK,
            ExistingPeriodicWorkPolicy.UPDATE,
            request,
        )
    }

    private fun cancelAllOperations() {
        operations.values.forEach { it.control.cancel(); it.job.cancel() }
        operations.clear()
    }

    private suspend fun Operation.awaitCompletion() = suspendCancellableCoroutine<Unit> { continuation ->
        val future = result
        future.addListener(
            {
                if (!continuation.isActive) return@addListener
                try {
                    future.get()
                    continuation.resume(Unit)
                } catch (error: Exception) {
                    continuation.resumeWithException(error)
                }
            },
            ContextCompat.getMainExecutor(context),
        )
    }

    private fun success(result: MethodChannel.Result, value: Any?) {
        mainHandler.post { result.success(value) }
    }

    private fun failure(result: MethodChannel.Result, error: Exception) {
        val guarded = error as? NetGuardException
        mainHandler.post { result.error(guarded?.code ?: "WORK_MANAGER_FAILED", error.message, null) }
    }

    private fun emit(scanId: String, kind: String, event: String, data: Map<String, Any?>) {
        mainHandler.post {
            eventSink?.success(data + mapOf("scanId" to scanId, "kind" to kind, "event" to event))
        }
    }
}
