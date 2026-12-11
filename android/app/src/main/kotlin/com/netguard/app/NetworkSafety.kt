package com.netguard.app

import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import java.net.Inet4Address
import java.util.Locale

class NetGuardException(val code: String, override val message: String) : Exception(message)

data class NetworkSnapshot(
    val ssid: String?,
    val bssid: String?,
    val gatewayIp: String,
    val phoneIp: String,
    val prefixLength: Int,
    val scanPrefixLength: Int,
    val rssi: Int,
    val linkSpeedMbps: Int,
    val frequencyMhz: Int,
    val band: String,
    val encryption: String,
) {
    val netmaskIp: String
        get() = NetworkSafety.prefixToMask(scanPrefixLength)

    val networkKey: String
        get() {
            // Gateway-only keys merge unrelated routers that both use 192.168.1.1/24.
            // SSID is stable across mesh AP roaming; BSSID is the fallback for hidden SSIDs.
            val identity = ssid?.takeIf { it.isNotBlank() }?.let { "ssid:$it" }
                ?: bssid?.let { "bssid:$it" }
                ?: "unidentified"
            return "$identity|$gatewayIp/$prefixLength"
        }

    fun toMap(): Map<String, Any?> = mapOf(
        "ssid" to ssid,
        "bssid" to bssid,
        "gatewayIp" to gatewayIp,
        "phoneIp" to phoneIp,
        "prefixLength" to prefixLength,
        "scanPrefixLength" to scanPrefixLength,
        "netmaskIp" to netmaskIp,
        "rssi" to rssi,
        "linkSpeedMbps" to linkSpeedMbps,
        "frequencyMhz" to frequencyMhz,
        "band" to band,
        "encryption" to encryption,
        "networkKey" to networkKey,
    )
}

data class WifiContext(val network: Network, val snapshot: NetworkSnapshot)

/** Native safety boundary. Flutter arguments are never trusted on their own. */
object NetworkSafety {
    const val PREFS = "netguard_native_state"
    const val KEY_CONSENT = "scan_consent_accepted"
    const val KEY_OWN_VPN = "own_vpn_running"
    const val KEY_DATABASE_PATH = "database_path"
    const val KEY_NOTIFICATIONS = "background_notifications"

    private val ipv4Pattern = Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$")

    fun preferences(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun setConsent(context: Context, accepted: Boolean) {
        preferences(context).edit().putBoolean(KEY_CONSENT, accepted).apply()
    }

    fun requireConsent(context: Context) {
        if (!preferences(context).getBoolean(KEY_CONSENT, false)) {
            throw NetGuardException(
                "CONSENT_REQUIRED",
                "Network scans are locked until the ownership consent is accepted.",
            )
        }
    }

    fun parseIpv4(value: String): Long {
        val candidate = value.trim()
        if (!ipv4Pattern.matches(candidate)) {
            throw NetGuardException(
                "INVALID_TARGET",
                "Only a numeric IPv4 address on the connected private Wi-Fi network is allowed.",
            )
        }
        val parts = candidate.split('.')
        var result = 0L
        for (part in parts) {
            val octet = part.toIntOrNull()
                ?: throw NetGuardException("INVALID_TARGET", "Invalid IPv4 address.")
            if (octet !in 0..255) {
                throw NetGuardException("INVALID_TARGET", "Invalid IPv4 address.")
            }
            result = (result shl 8) or octet.toLong()
        }
        return result
    }

    fun longToIp(value: Long): String {
        val v = value and 0xFFFFFFFFL
        return "${(v shr 24) and 255}.${(v shr 16) and 255}.${(v shr 8) and 255}.${v and 255}"
    }

    fun isPrivateIpv4(value: Long): Boolean {
        val first = (value ushr 24) and 255
        val second = (value ushr 16) and 255
        return first == 10L ||
            (first == 172L && second in 16L..31L) ||
            (first == 192L && second == 168L)
    }

    fun prefixToMask(prefix: Int): String {
        val safePrefix = prefix.coerceIn(0, 32)
        val mask = if (safePrefix == 0) 0L else (0xFFFFFFFFL shl (32 - safePrefix)) and 0xFFFFFFFFL
        return longToIp(mask)
    }

    fun maskForPrefix(prefix: Int): Long {
        if (prefix <= 0) return 0L
        if (prefix >= 32) return 0xFFFFFFFFL
        return (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
    }

    fun effectiveScanPrefix(prefixLength: Int): Int =
        if (prefixLength in 24..30) prefixLength else 24

    fun requireAllowedTarget(snapshot: NetworkSnapshot, target: String, gatewayOnly: Boolean = false): Long {
        val targetLong = parseIpv4(target)
        if (!isPrivateIpv4(targetLong)) {
            throw NetGuardException(
                "PUBLIC_TARGET_REJECTED",
                "Public IP addresses and internet targets are blocked by the native safety policy.",
            )
        }
        val phoneLong = parseIpv4(snapshot.phoneIp)
        val gatewayLong = parseIpv4(snapshot.gatewayIp)
        if (gatewayOnly && targetLong != gatewayLong) {
            throw NetGuardException("GATEWAY_ONLY", "Router checks only run against the current gateway.")
        }
        // Always permit the actual gateway when Android reports a valid broader private subnet.
        // Other targets remain bounded to the phone's /24 (or smaller reported LAN) to prevent huge sweeps.
        if (targetLong == gatewayLong && snapshot.prefixLength in 8..30) {
            val actualMask = maskForPrefix(snapshot.prefixLength)
            if ((targetLong and actualMask) == (phoneLong and actualMask)) return targetLong
        }
        val prefix = effectiveScanPrefix(snapshot.prefixLength)
        val mask = maskForPrefix(prefix)
        if ((targetLong and mask) != (phoneLong and mask)) {
            throw NetGuardException(
                "FOREIGN_SUBNET_REJECTED",
                "The target is outside the phone's bounded connected Wi-Fi subnet.",
            )
        }
        return targetLong
    }

    fun requireWifi(context: Context, requireMetadataPermissions: Boolean = true): WifiContext {
        requireConsent(context)
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
            ?: throw NetGuardException("NO_WIFI", "Connectivity service is unavailable.")

        val activeNetwork = connectivity.activeNetwork
        val activeCapabilities = activeNetwork?.let(connectivity::getNetworkCapabilities)
        val ownVpnRunning = DnsVpnService.isRunning && preferences(context).getBoolean(KEY_OWN_VPN, false)
        if (activeCapabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true && !ownVpnRunning) {
            throw NetGuardException(
                "VPN_ACTIVE",
                "Another VPN is active. Disconnect it before auditing the local Wi-Fi network.",
            )
        }

        var wifiNetwork: Network? = null
        var linkProperties: LinkProperties? = null
        if (activeCapabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
            wifiNetwork = activeNetwork
            linkProperties = connectivity.getLinkProperties(activeNetwork)
        } else {
            for (candidate in connectivity.allNetworks) {
                val capabilities = connectivity.getNetworkCapabilities(candidate) ?: continue
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    wifiNetwork = candidate
                    linkProperties = connectivity.getLinkProperties(candidate)
                    break
                }
            }
        }

        if (wifiNetwork == null || linkProperties == null) {
            val mobileOnly = activeCapabilities?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
            throw NetGuardException(
                if (mobileOnly) "MOBILE_DATA_ONLY" else "NO_WIFI",
                if (mobileOnly) "Connect to your own Wi-Fi network; mobile data cannot be scanned." else "Connect to a Wi-Fi network first.",
            )
        }

        if (requireMetadataPermissions) {
            requireMetadataAccess(context)
        }

        val ipv4Address = linkProperties.linkAddresses.firstOrNull { it.address is Inet4Address }
            ?: throw NetGuardException("NO_WIFI", "The Wi-Fi network has no IPv4 address.")
        if (ipv4Address.prefixLength !in 8..30) {
            throw NetGuardException(
                "UNSUPPORTED_SUBNET",
                "The Wi-Fi prefix must be between /8 and /30 so scanning cannot escape the connected subnet.",
            )
        }
        val phoneIp = ipv4Address.address.hostAddress
            ?: throw NetGuardException("NO_WIFI", "Unable to determine the phone IP address.")
        if (!isPrivateIpv4(parseIpv4(phoneIp))) {
            throw NetGuardException(
                "PUBLIC_NETWORK_REJECTED",
                "NetGuard only operates on RFC1918 private Wi-Fi networks.",
            )
        }

        val wifiManager = context.applicationContext.getSystemService(WifiManager::class.java)
        val dhcp = try {
            @Suppress("DEPRECATION")
            wifiManager?.dhcpInfo
        } catch (_: SecurityException) {
            null
        }
        val gatewayIp = linkProperties.routes.firstOrNull {
            it.isDefaultRoute && it.gateway is Inet4Address
        }?.gateway?.hostAddress ?: dhcp?.let {
            if (it.gateway == 0) null else littleEndianIntToIp(it.gateway)
        } ?: throw NetGuardException(
            "GATEWAY_UNAVAILABLE",
            "Android did not expose the current Wi-Fi gateway; NetGuard will not guess one.",
        )
        if (!isPrivateIpv4(parseIpv4(gatewayIp))) {
            throw NetGuardException("PUBLIC_NETWORK_REJECTED", "The gateway is not a private IPv4 address.")
        }

        val wifiInfo: WifiInfo? = try {
            @Suppress("DEPRECATION")
            wifiManager?.connectionInfo
        } catch (_: SecurityException) {
            null
        }
        val rawSsid = try {
            @Suppress("DEPRECATION")
            wifiInfo?.ssid
        } catch (_: SecurityException) {
            null
        }
        val ssid = rawSsid?.removePrefix("\"")?.removeSuffix("\"")?.takeUnless {
            it.isBlank() || it == "<unknown ssid>"
        }
        val bssid = try {
            @Suppress("DEPRECATION")
            wifiInfo?.bssid?.uppercase(Locale.US)?.takeUnless {
                it == "02:00:00:00:00:00" || it == "00:00:00:00:00:00"
            }
        } catch (_: SecurityException) {
            null
        }
        val rssi = wifiInfo?.rssi ?: -127
        val linkSpeed = try {
            @Suppress("DEPRECATION")
            wifiInfo?.linkSpeed ?: 0
        } catch (_: SecurityException) {
            0
        }
        val frequency = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
            try {
                @Suppress("DEPRECATION")
                wifiInfo?.frequency ?: 0
            } catch (_: SecurityException) {
                0
            }
        } else 0
        val encryption = detectConnectedEncryption(wifiManager, wifiInfo, bssid, ssid)

        val snapshot = NetworkSnapshot(
            ssid = ssid,
            bssid = bssid,
            gatewayIp = gatewayIp,
            phoneIp = phoneIp,
            prefixLength = ipv4Address.prefixLength,
            scanPrefixLength = effectiveScanPrefix(ipv4Address.prefixLength),
            rssi = rssi,
            linkSpeedMbps = linkSpeed,
            frequencyMhz = frequency,
            band = frequencyToBand(frequency),
            encryption = encryption,
        )
        // Ensures gateway and phone form a coherent bounded local subnet.
        requireAllowedTarget(snapshot, gatewayIp)
        return WifiContext(wifiNetwork, snapshot)
    }

    fun requireMetadataAccess(context: Context) {
        val fineLocation = ContextCompat.checkSelfPermission(
            context,
            android.Manifest.permission.ACCESS_FINE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        if (!fineLocation) {
            throw NetGuardException(
                "LOCATION_PERMISSION_REQUIRED",
                "Android requires precise location permission to reveal the Wi-Fi name and scan nearby APs.",
            )
        }
        if (Build.VERSION.SDK_INT >= 33) {
            val nearby = ContextCompat.checkSelfPermission(
                context,
                android.Manifest.permission.NEARBY_WIFI_DEVICES,
            ) == PackageManager.PERMISSION_GRANTED
            if (!nearby) {
                throw NetGuardException(
                    "NEARBY_PERMISSION_REQUIRED",
                    "Nearby Wi-Fi devices permission is required on Android 13 and newer.",
                )
            }
        }
        val locationManager = context.getSystemService(LocationManager::class.java)
        val locationEnabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            locationManager?.isLocationEnabled == true
        } else {
            locationManager?.isProviderEnabled(LocationManager.GPS_PROVIDER) == true ||
                locationManager?.isProviderEnabled(LocationManager.NETWORK_PROVIDER) == true
        }
        if (!locationEnabled) {
            throw NetGuardException(
                "LOCATION_OFF",
                "Android requires Location services to be on to read Wi-Fi scan details.",
            )
        }
    }

    private fun detectConnectedEncryption(
        wifiManager: WifiManager?,
        wifiInfo: WifiInfo?,
        bssid: String?,
        ssid: String?,
    ): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && wifiInfo != null) {
            try {
                return when (wifiInfo.currentSecurityType) {
                    WifiInfo.SECURITY_TYPE_OPEN -> "Open"
                    WifiInfo.SECURITY_TYPE_WEP -> "WEP"
                    WifiInfo.SECURITY_TYPE_PSK -> "WPA/WPA2"
                    WifiInfo.SECURITY_TYPE_EAP -> "WPA2-Enterprise"
                    WifiInfo.SECURITY_TYPE_SAE -> "WPA3"
                    WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
                    WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> "WPA3-Enterprise"
                    WifiInfo.SECURITY_TYPE_OWE -> "OWE"
                    else -> "Unknown"
                }
            } catch (_: SecurityException) {
                // Fall back to the matching ScanResult below.
            }
        }
        val capabilities = try {
            @Suppress("DEPRECATION")
            wifiManager?.scanResults?.firstOrNull {
                (bssid != null && it.BSSID?.uppercase(Locale.US) == bssid) ||
                    (ssid != null && it.SSID == ssid)
            }?.capabilities
        } catch (_: SecurityException) {
            null
        }
        return securityFromCapabilities(capabilities)
    }

    fun securityFromCapabilities(capabilities: String?): String {
        val caps = capabilities?.uppercase(Locale.US).orEmpty()
        return when {
            caps.contains("SAE") || caps.contains("WPA3") -> "WPA3"
            caps.contains("WPA2") || caps.contains("RSN") -> "WPA2"
            caps.contains("WPA") -> "WPA"
            caps.contains("WEP") -> "WEP"
            caps.contains("OWE") -> "OWE"
            caps.isEmpty() -> "Unknown"
            else -> "Open"
        }
    }

    fun frequencyToBand(frequency: Int): String = when (frequency) {
        in 2400..2500 -> "2.4 GHz"
        in 4900..5925 -> "5 GHz"
        in 5926..7125 -> "6 GHz"
        else -> "Unknown"
    }

    fun frequencyToChannel(frequency: Int): Int = when (frequency) {
        2484 -> 14
        in 2412..2472 -> (frequency - 2407) / 5
        in 5000..5895 -> (frequency - 5000) / 5
        in 5955..7115 -> (frequency - 5950) / 5
        else -> 0
    }

    private fun littleEndianIntToIp(value: Int): String =
        "${value and 255}.${(value shr 8) and 255}.${(value shr 16) and 255}.${(value ushr 24) and 255}"
}
