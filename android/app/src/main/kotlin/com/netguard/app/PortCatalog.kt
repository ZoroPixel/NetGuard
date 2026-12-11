package com.netguard.app

import java.util.Locale

data class ServiceIdentity(val product: String?, val version: String?)

object PortCatalog {
    val commonDiscoveryPorts = listOf(80, 443, 22, 53, 8080, 5353)

    // Curated compact top-100 profile (exactly 100 unique TCP ports).
    val quickPorts = listOf(
        1, 3, 7, 9, 13, 17, 19, 20, 21, 22,
        23, 25, 26, 37, 49, 53, 67, 68, 69, 70,
        79, 80, 81, 82, 83, 88, 102, 110, 111, 113,
        119, 123, 135, 137, 139, 143, 161, 179, 389, 443,
        445, 465, 500, 512, 513, 514, 515, 520, 523, 548,
        554, 587, 593, 623, 631, 636, 873, 902, 989, 990,
        993, 995, 1080, 1194, 1433, 1434, 1521, 1723, 1883, 1900,
        2049, 2082, 2083, 2086, 2087, 2222, 2375, 2483, 2484, 3000,
        3128, 3306, 3389, 3690, 4369, 5000, 5001, 5060, 5222, 5353,
        5432, 5601, 5672, 5900, 6000, 6379, 6667, 8000, 8080, 8443,
    )

    private val extraCommonPorts = listOf(
        1080, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 2222, 2375, 3000,
        3128, 3306, 3389, 4443, 4567, 5000, 5001, 5060, 5222, 5353, 5432,
        5601, 5672, 5900, 5984, 6000, 6379, 6667, 7001, 8000, 8008, 8080,
        8081, 8086, 8088, 8443, 8888, 9000, 9090, 9200, 9300, 10000, 11211,
        27017, 27018, 32400, 49152,
    )

    // Curated ports are prioritized before filling with low well-known ports, capped at 1,000.
    val standardPorts: List<Int> =
        (quickPorts + extraCommonPorts + (1..1024).toList()).distinct().take(1000).sorted()

    init {
        check(quickPorts.size == 100 && quickPorts.distinct().size == 100) {
            "Quick scan profile must contain exactly 100 unique ports"
        }
        check(standardPorts.size == 1000) { "Standard scan profile must contain 1000 ports" }
    }

    private val services = mapOf(
        20 to "FTP Data", 21 to "FTP", 22 to "SSH", 23 to "Telnet", 25 to "SMTP",
        53 to "DNS", 67 to "DHCP", 68 to "DHCP", 69 to "TFTP", 80 to "HTTP",
        110 to "POP3", 111 to "RPC", 123 to "NTP", 135 to "MS RPC", 137 to "NetBIOS",
        139 to "NetBIOS", 143 to "IMAP", 161 to "SNMP", 389 to "LDAP", 443 to "HTTPS",
        445 to "SMB", 465 to "SMTPS", 500 to "IKE", 514 to "Syslog", 515 to "LPD",
        548 to "AFP", 554 to "RTSP", 587 to "SMTP Submission", 631 to "IPP Printing",
        636 to "LDAPS", 873 to "rsync", 902 to "VMware", 989 to "FTPS", 990 to "FTPS",
        993 to "IMAPS", 995 to "POP3S", 1080 to "SOCKS", 1194 to "OpenVPN",
        1433 to "MS SQL", 1521 to "Oracle DB", 1723 to "PPTP", 1883 to "MQTT",
        1900 to "SSDP/UPnP", 2049 to "NFS", 2375 to "Docker API", 3000 to "Dev HTTP",
        3128 to "HTTP Proxy", 3306 to "MySQL", 3389 to "RDP", 5000 to "HTTP/UPnP",
        5060 to "SIP", 5353 to "mDNS", 5432 to "PostgreSQL", 5601 to "Kibana",
        5672 to "AMQP", 5900 to "VNC", 5984 to "CouchDB", 6379 to "Redis",
        7001 to "WebLogic", 8000 to "HTTP Alt", 8008 to "HTTP Alt", 8080 to "HTTP Proxy",
        8081 to "HTTP Alt", 8086 to "InfluxDB", 8443 to "HTTPS Alt", 9000 to "HTTP/PHP-FPM",
        9090 to "Prometheus", 9200 to "Elasticsearch", 10000 to "Webmin",
        11211 to "Memcached", 27017 to "MongoDB", 32400 to "Plex",
    )

    private val risks = mapOf(
        23 to "critical", 21 to "high", 69 to "high", 135 to "high", 137 to "medium",
        139 to "high", 445 to "high", 512 to "critical", 513 to "critical", 514 to "medium",
        873 to "high", 1080 to "medium", 1433 to "high", 1521 to "high", 1723 to "high",
        1900 to "medium", 2049 to "high", 2375 to "critical", 3128 to "medium",
        3306 to "high", 3389 to "high", 5000 to "medium", 5432 to "high", 5601 to "medium",
        5900 to "high", 5984 to "high", 6379 to "critical", 8086 to "high",
        9200 to "high", 11211 to "high", 27017 to "high", 22 to "medium",
        161 to "medium", 389 to "medium", 53 to "low", 80 to "low", 8080 to "low",
    )

    fun serviceName(port: Int): String = services[port] ?: if (port in 1..1023) "Well-known TCP" else "TCP service"

    fun riskFor(port: Int): String = risks[port] ?: "info"

    fun parseIdentity(productHint: String?, banner: String?): ServiceIdentity {
        if (banner.isNullOrBlank()) return ServiceIdentity(productHint, null)
        val server = Regex("(?im)^Server:\\s*([A-Za-z0-9._-]+)(?:/([0-9][A-Za-z0-9._-]*))?")
            .find(banner)
        if (server != null) {
            return ServiceIdentity(server.groupValues[1], server.groupValues[2].ifBlank { null })
        }
        val ssh = Regex("(?i)SSH-[0-9.]+-([A-Za-z0-9._-]+?)[_ ]([0-9][A-Za-z0-9._-]*)")
            .find(banner)
        if (ssh != null) return ServiceIdentity(ssh.groupValues[1], ssh.groupValues[2])
        val ftp = Regex("(?i)\\b(vsftpd|ProFTPD|FileZilla Server|Pure-FTPd)\\s+([0-9][A-Za-z0-9._-]*)")
            .find(banner)
        if (ftp != null) return ServiceIdentity(ftp.groupValues[1], ftp.groupValues[2])
        val generic = Regex("(?i)\\b(Apache|nginx|lighttpd|OpenSSH|dropbear|dnsmasq|MiniUPnPd)[/ _-]([0-9][A-Za-z0-9._-]*)")
            .find(banner)
        if (generic != null) return ServiceIdentity(generic.groupValues[1], generic.groupValues[2])
        return ServiceIdentity(productHint, null)
    }

    fun cleanBanner(raw: String): String = raw
        .replace(Regex("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F]"), "")
        .trim()
        .take(240)

    fun guessDeviceType(
        ip: String,
        gatewayIp: String,
        hostname: String?,
        ports: Collection<Int>,
        serviceHints: Collection<String>,
    ): String {
        val text = (listOfNotNull(hostname) + serviceHints).joinToString(" ").lowercase(Locale.US)
        return when {
            ip == gatewayIp -> "router"
            listOf("camera", "ipcam", "hikvision", "dahua", "wyze", "ring").any(text::contains) ||
                (554 in ports && 80 in ports) -> "camera"
            listOf("printer", "ipp", "epson", "brother", "hp ", "canon", "xerox").any(text::contains) ||
                631 in ports || 9100 in ports -> "printer"
            listOf("tv", "bravia", "roku", "chromecast", "googlecast", "airplay", "webos", "tizen").any(text::contains) ||
                8008 in ports || 8060 in ports -> "tv"
            listOf("iphone", "ipad", "android", "pixel", "galaxy", "phone").any(text::contains) -> "phone"
            3389 in ports || 445 in ports || 22 in ports || 548 in ports -> "pc"
            else -> "unknown"
        }
    }
}
