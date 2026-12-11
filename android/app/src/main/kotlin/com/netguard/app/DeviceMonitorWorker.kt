package com.netguard.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.database.sqlite.SQLiteDatabase
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale

class DeviceMonitorWorker(
    appContext: Context,
    workerParams: WorkerParameters,
) : CoroutineWorker(appContext, workerParams) {
    override suspend fun doWork(): Result {
        val prefs = NetworkSafety.preferences(applicationContext)
        if (!prefs.getBoolean("background_monitoring", false) ||
            !prefs.getBoolean(NetworkSafety.KEY_CONSENT, false)
        ) return Result.success()
        if (!ScanArbiter.tryAcquire("worker")) return Result.retry()
        val control = ScanControl()
        try {
            val wifi = try {
                NetworkSafety.requireWifi(applicationContext, requireMetadataPermissions = false)
            } catch (_: NetGuardException) {
                return Result.success()
            }
            val tuning = ScanTuning(
                prefs.getInt("scan_concurrency", 50),
                prefs.getInt("scan_timeout_ms", 1000),
            )
            val devices = NetworkScanner(applicationContext).discoverDevices(
                wifi,
                tuning,
                control,
            ) { _, _ -> }
            currentCoroutineContext().ensureActive()
            if (!prefs.getBoolean(NetworkSafety.KEY_CONSENT, false) ||
                !prefs.getBoolean("background_monitoring", false)
            ) return Result.success()
            val databasePath = prefs.getString(NetworkSafety.KEY_DATABASE_PATH, null)
                ?: return Result.retry()
            val canonical = File(databasePath).canonicalPath
            if (!canonical.startsWith(applicationContext.applicationInfo.dataDir + File.separator)) {
                return Result.failure()
            }
            persistResults(canonical, wifi.snapshot, devices, prefs)
            return Result.success()
        } catch (error: kotlinx.coroutines.CancellationException) {
            throw error
        } catch (error: android.database.sqlite.SQLiteException) {
            return if (runAttemptCount < 3) Result.retry() else Result.failure()
        } catch (_: Exception) {
            return if (runAttemptCount < 2) Result.retry() else Result.failure()
        } finally {
            control.cancel()
            ScanArbiter.release()
        }
    }

    private fun persistResults(
        path: String,
        network: NetworkSnapshot,
        devices: List<Map<String, Any?>>,
        prefs: android.content.SharedPreferences,
    ) {
        val db = SQLiteDatabase.openDatabase(path, null, SQLiteDatabase.OPEN_READWRITE)
        db.execSQL("PRAGMA foreign_keys = ON")
        db.rawQuery("PRAGMA busy_timeout = 5000", null).use { it.moveToFirst() }
        val now = System.currentTimeMillis()
        val scanId = "bg_$now"
        var newUntrusted = 0
        var firstNewIp: String? = null
        var hadBaseline = false
        try {
            db.beginTransaction()
            val networkKey = resolveNetworkKey(db, network)
            val known = mutableMapOf<String, KnownDevice>()
            db.query(
                "devices",
                arrayOf("ip", "is_trusted", "open_ports", "vendor", "services"),
                "network_key = ?",
                arrayOf(networkKey),
                null,
                null,
                null,
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    val ports = runCatching {
                        val array = JSONArray(cursor.getString(2).orEmpty())
                        (0 until array.length()).mapNotNull { array.optInt(it).takeIf { port -> port > 0 } }
                    }.getOrDefault(emptyList())
                    known[cursor.getString(0)] = KnownDevice(
                        trusted = cursor.getInt(1) == 1,
                        openPorts = ports,
                        vendor = cursor.getString(3)?.ifBlank { null } ?: "Unknown",
                        services = cursor.getString(4).orEmpty(),
                    )
                }
            }
            db.rawQuery(
                """SELECT COUNT(*) FROM scans WHERE network_key = ? AND scan_type = 'devices'
                    AND summary NOT LIKE '%"started":true%'
                    AND summary NOT LIKE '%"cancelled":true%'
                    AND summary NOT LIKE '%"error":%'""",
                arrayOf(networkKey),
            ).use { cursor ->
                hadBaseline = cursor.moveToFirst() && cursor.getLong(0) > 0
            }
            val scan = ContentValues().apply {
                put("id", scanId)
                put("scanned_at", now)
                put("network_name", network.ssid ?: "Wi-Fi")
                put("network_key", networkKey)
                put("scan_type", "devices")
                putNull("target")
                put("summary", JSONObject(mapOf("background" to true, "found" to devices.size, "new" to 0)).toString())
                put("device_count", devices.size)
            }
            db.insertOrThrow("scans", null, scan)
            val ouiTable = if (devices.any { it["mac"] is String }) loadOuiTable() else null

            for (device in devices) {
                val ip = device["ip"] as String
                val hostname = device["hostname"] as? String
                val discoveredPorts = (device["openPorts"] as? List<*>)?.mapNotNull { (it as? Number)?.toInt() }.orEmpty()
                val ports = JSONArray(discoveredPorts).toString()
                val servicesMaps = (device["services"] as? List<*>)?.filterIsInstance<Map<*, *>>().orEmpty()
                val services = JSONArray(
                    servicesMaps.map { raw -> JSONObject(raw.entries.associate { it.key.toString() to it.value }) },
                ).toString()
                val previous = known[ip]
                val vendor = vendorFor(device["mac"] as? String, ouiTable).let { lookedUp ->
                    if (lookedUp == "Unknown") previous?.vendor ?: lookedUp else lookedUp
                }
                if (previous != null) {
                    val mergedPorts = (previous.openPorts + discoveredPorts).distinct().sorted()
                    val update = ContentValues().apply {
                        put("last_seen", now)
                        put("open_ports", JSONArray(mergedPorts).toString())
                        put("vendor", vendor)
                        put("services", mergeServices(previous.services, services))
                        if (hostname != null) put("hostname", hostname)
                    }
                    db.update("devices", update, "network_key = ? AND ip = ?", arrayOf(networkKey, ip))
                } else {
                    val insert = ContentValues().apply {
                        put("network_key", networkKey)
                        put("ip", ip)
                        put("mac", device["mac"] as? String)
                        put("hostname", hostname)
                        put("vendor", vendor)
                        put("device_type", device["deviceType"] as? String ?: "unknown")
                        putNull("custom_name")
                        put("is_trusted", 0)
                        put("is_new", if (hadBaseline) 1 else 0)
                        put("first_seen", now)
                        put("last_seen", now)
                        put("open_ports", ports)
                        put("services", services)
                    }
                    db.insertWithOnConflict("devices", null, insert, SQLiteDatabase.CONFLICT_IGNORE)
                    if (hadBaseline) {
                        newUntrusted++
                        if (firstNewIp == null) firstNewIp = ip
                        val alert = ContentValues().apply {
                            put("created_at", now)
                            put("network_key", networkKey)
                            put("device_ip", ip)
                            put("title_key", "alert.new_device")
                            put("body", hostname?.let { "$it ($ip)" } ?: ip)
                            put("is_read", 0)
                        }
                        db.insert("alerts", null, alert)
                    }
                }
                val snapshot = ContentValues().apply {
                    put("scan_id", scanId)
                    put("ip", ip)
                    put("hostname", hostname)
                    put("vendor", vendor)
                    put("device_type", device["deviceType"] as? String ?: "unknown")
                    put("open_ports_json", ports)
                }
                db.insert("scan_devices", null, snapshot)
            }
            db.execSQL(
                "UPDATE scans SET summary = ? WHERE id = ?",
                arrayOf(JSONObject(mapOf("background" to true, "found" to devices.size, "new" to newUntrusted)).toString(), scanId),
            )
            db.setTransactionSuccessful()
        } finally {
            if (db.inTransaction()) db.endTransaction()
            db.close()
        }
        if (hadBaseline && newUntrusted > 0 && prefs.getBoolean(NetworkSafety.KEY_NOTIFICATIONS, true)) {
            showNewDeviceNotification(newUntrusted, firstNewIp, network.ssid, prefs)
        }
    }

    private fun resolveNetworkKey(db: SQLiteDatabase, network: NetworkSnapshot): String {
        val legacyPrefix = "${network.gatewayIp}/${network.prefixLength}"
        val legacyScanPrefix = "${network.gatewayIp}/${network.scanPrefixLength}"
        val knownNetworks = "(SELECT network_key FROM scans UNION SELECT network_key FROM devices)"
        fun candidates(where: String, args: Array<String>): List<String> {
            val values = mutableListOf<String>()
            db.rawQuery("SELECT DISTINCT network_key FROM $knownNetworks WHERE $where LIMIT 2", args).use { cursor ->
                while (cursor.moveToNext()) cursor.getString(0)?.let(values::add)
            }
            return values
        }
        if (network.ssid.isNullOrBlank() && network.bssid.isNullOrBlank()) {
            val matches = candidates(
                "network_key LIKE ? OR network_key IN (?, ?)",
                arrayOf("%|$legacyPrefix", legacyPrefix, legacyScanPrefix),
            )
            return if (matches.size == 1) matches.first() else network.networkKey
        }
        if (candidates("network_key = ?", arrayOf(network.networkKey)).isNotEmpty()) return network.networkKey
        val legacy = candidates("network_key IN (?, ?)", arrayOf(legacyPrefix, legacyScanPrefix))
        return if (legacy.size == 1) legacy.first() else network.networkKey
    }

    private data class KnownDevice(val trusted: Boolean, val openPorts: List<Int>, val vendor: String, val services: String)

    private fun mergeServices(previousJson: String, freshJson: String): String {
        val merged = linkedMapOf<String, JSONObject>()
        for (raw in listOf(freshJson, previousJson)) {
            val array = runCatching { JSONArray(raw) }.getOrNull() ?: continue
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val key = "${item.optString("source")}|${item.optInt("port", -1)}|${item.optString("service")}"
                if (!merged.containsKey(key)) merged[key] = item
            }
        }
        return JSONArray(merged.values.take(80)).toString()
    }

    private fun loadOuiTable(): JSONObject? = runCatching {
        applicationContext.assets.open("flutter_assets/assets/data/oui_table.json").bufferedReader().use {
            JSONObject(it.readText()).optJSONObject("vendors")
        }
    }.getOrNull()

    private fun vendorFor(mac: String?, table: JSONObject?): String {
        if (mac == null || table == null) return "Unknown"
        val normalized = mac.uppercase(Locale.US).replace('-', ':')
        if (normalized.length < 8 || normalized[1] in listOf('2', '6', 'A', 'E')) return "Unknown"
        return table.optString(normalized.substring(0, 8), "Unknown")
    }

    private fun showNewDeviceNotification(
        count: Int,
        firstIp: String?,
        ssid: String?,
        prefs: android.content.SharedPreferences,
    ) {
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(
                applicationContext,
                android.Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) return
        val manager = applicationContext.getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            ALERTS_CHANNEL,
            "NetGuard device alerts",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply { description = "Local alerts when an untrusted device joins your own Wi-Fi" }
        manager.createNotificationChannel(channel)
        val arabic = prefs.getString("notification_language", "ar") == "ar"
        val title = if (arabic) "انضم جهاز جديد إلى شبكتك" else "New device joined your network"
        val text = if (count == 1) {
            if (arabic) "جهاز غير موثوق: ${firstIp.orEmpty()} — ${ssid ?: "Wi-Fi"}" else "Untrusted device: ${firstIp.orEmpty()} — ${ssid ?: "Wi-Fi"}"
        } else if (arabic) "تم اكتشاف $count أجهزة جديدة غير موثوقة" else "$count new untrusted devices were discovered"
        val launch = applicationContext.packageManager.getLaunchIntentForPackage(applicationContext.packageName)
            ?.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (launch == null) return
        val pending = PendingIntent.getActivity(
            applicationContext,
            4101,
            launch,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(applicationContext, ALERTS_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()
        manager.notify(4101, notification)
    }

    companion object {
        const val UNIQUE_WORK = "netguard_device_monitor"
        const val ALERTS_CHANNEL = "netguard_device_alerts_native"
    }
}
