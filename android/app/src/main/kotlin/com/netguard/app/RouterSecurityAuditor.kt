package com.netguard.app

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLSocket
import javax.net.ssl.HttpsURLConnection

data class AuditCheck(
    val id: String,
    val status: String,
    val severity: String,
    val details: Map<String, Any?> = emptyMap(),
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "id" to id,
        "status" to status,
        "severity" to severity,
        "details" to details,
    )
}

private data class RawHttpResponse(
    val status: Int,
    val headers: Map<String, String>,
    val body: String,
    val path: String,
)

private data class CredentialPair(val username: String, val password: String)

class RouterSecurityAuditor(
    private val context: android.content.Context,
    private val scanner: NetworkScanner,
    private val loadAsset: (String) -> ByteArray,
) {
    suspend fun runBaseAudit(
        wifi: WifiContext,
        tuning: ScanTuning,
        control: ScanControl,
        emit: suspend (String, Map<String, Any?>) -> Unit,
    ): List<AuditCheck> {
        val ip = wifi.snapshot.gatewayIp
        NetworkSafety.requireAllowedTarget(wifi.snapshot, ip, gatewayOnly = true)
        val checks = mutableListOf<AuditCheck>()
        emit("progress", mapOf("completed" to 0, "total" to 5, "stage" to "admin"))

        val http = runCatching { httpRequest(wifi, 80, false, "GET", "/", emptyMap(), null, control) }.getOrNull()
        val https = runCatching { httpRequest(wifi, 443, true, "GET", "/", emptyMap(), null, control) }.getOrNull()
        val httpsOpen = https != null ||
            scanner.openTcpPort(wifi.network, ip, 443, tuning.safeTimeoutMs, false, control) != null
        val httpOpen = http != null ||
            scanner.openTcpPort(wifi.network, ip, 80, tuning.safeTimeoutMs, false, control) != null
        val redirectsToHttps = http?.status in 300..399 &&
            http?.headers?.get("location")?.startsWith("https://", ignoreCase = true) == true
        val servesAuthentication = http != null && (
            http.status in 200..399 || http.headers.containsKey("www-authenticate") || http.status == 401
            ) && !redirectsToHttps
        val adminCheck = when {
            !httpOpen -> AuditCheck(
                "router.admin_http", "pass", "none",
                mapOf("httpOpen" to false, "httpsOpen" to httpsOpen),
            )
            redirectsToHttps -> AuditCheck(
                "router.admin_http", "pass", "none",
                mapOf("httpOpen" to true, "httpsOpen" to true, "redirectsToHttps" to true),
            )
            servesAuthentication && !httpsOpen -> AuditCheck(
                "router.admin_http", "fail", "high",
                mapOf("httpOpen" to true, "httpsOpen" to false, "statusCode" to http?.status),
            )
            servesAuthentication && httpsOpen -> AuditCheck(
                "router.admin_http", "warn", "medium",
                mapOf("httpOpen" to true, "httpsOpen" to true, "statusCode" to http?.status),
            )
            else -> AuditCheck(
                "router.admin_http", "warn", "low",
                mapOf("httpOpen" to httpOpen, "httpsOpen" to httpsOpen, "inconclusive" to true),
            )
        }
        checks.add(adminCheck)
        emit("check", mapOf("check" to adminCheck.toMap()))
        emit("progress", mapOf("completed" to 1, "total" to 5, "stage" to "services"))

        for ((index, spec) in listOf(
            Triple(23, "router.telnet", "Telnet"),
            Triple(21, "router.ftp", "FTP"),
            Triple(22, "router.ssh", "SSH"),
        ).withIndex()) {
            control.check()
            val open = scanner.openTcpPort(wifi.network, ip, spec.first, tuning.safeTimeoutMs, true, control)
            val check = when {
                open == null -> AuditCheck(spec.second, "pass", "none", mapOf("port" to spec.first))
                spec.first == 22 -> AuditCheck(
                    spec.second, "warn", "medium",
                    mapOf("port" to 22, "banner" to open.banner, "product" to open.product, "version" to open.version),
                )
                else -> AuditCheck(
                    spec.second, "fail", "high",
                    mapOf("port" to spec.first, "banner" to open.banner, "product" to open.product, "version" to open.version),
                )
            }
            checks.add(check)
            emit("check", mapOf("check" to check.toMap()))
            emit("progress", mapOf("completed" to index + 2, "total" to 5, "stage" to spec.third))
        }

        control.check()
        val upnpHits = SsdpMdnsDiscovery(context).discoverSsdp(
            wifi.network,
            wifi.snapshot,
            timeoutMs = 2200,
            gatewayOnly = true,
        )
        val upnpCheck = if (upnpHits.isEmpty()) {
            AuditCheck("router.upnp", "pass", "none", mapOf("detected" to false))
        } else {
            AuditCheck(
                "router.upnp", "warn", "medium",
                mapOf(
                    "detected" to true,
                    "services" to upnpHits.mapNotNull { it.service }.distinct().take(6),
                    "servers" to upnpHits.mapNotNull { it.server }.distinct().take(4),
                ),
            )
        }
        checks.add(upnpCheck)
        emit("check", mapOf("check" to upnpCheck.toMap()))

        val fingerprint = detectRouterDetails(http, https, upnpHits)
        checks.add(fingerprint)
        emit("check", mapOf("check" to fingerprint.toMap()))
        emit("progress", mapOf("completed" to 5, "total" to 5, "stage" to "complete"))
        return checks
    }

    suspend fun runDefaultCredentialCheck(
        wifi: WifiContext,
        confirmation: String,
        control: ScanControl,
        emit: suspend (String, Map<String, Any?>) -> Unit,
    ): AuditCheck = withContext(Dispatchers.IO) {
        if (confirmation != REQUIRED_CONFIRMATION) {
            throw NetGuardException(
                "EXPLICIT_CONFIRMATION_REQUIRED",
                "Default-credential testing requires the separate owner confirmation dialog.",
            )
        }
        if (!credentialCheckRunning.compareAndSet(false, true)) {
            throw NetGuardException("CREDENTIAL_CHECK_BUSY", "A credential check is already running.")
        }
        try {
            val gateway = wifi.snapshot.gatewayIp
            NetworkSafety.requireAllowedTarget(wifi.snapshot, gateway, gatewayOnly = true)
            val credentials = loadBundledCredentials()
            val initialHttp = runCatching {
                httpRequest(wifi, 80, false, "GET", "/", emptyMap(), null, control)
            }.getOrNull()
            val initial = initialHttp ?: runCatching {
                httpRequest(wifi, 443, true, "GET", "/", emptyMap(), null, control)
            }.getOrNull()
            if (initial == null) {
                return@withContext AuditCheck(
                    "router.default_credentials", "warn", "low",
                    mapOf("testedAttempts" to 0, "reason" to "web_unavailable"),
                )
            }
            val useTls = initialHttp == null
            val port = if (useTls) 443 else 80
            val authHeader = initial.headers["www-authenticate"].orEmpty()
            val isBasic = authHeader.contains("basic", ignoreCase = true)
            val form = if (!isBasic) findPasswordForm(initial.body, gateway, port, useTls, initial.path) else null
            if (!isBasic && form == null) {
                return@withContext AuditCheck(
                    "router.default_credentials", "warn", "low",
                    mapOf("testedAttempts" to 0, "reason" to "unsupported_login"),
                )
            }

            emit("start", mapOf("total" to credentials.size, "credentialCheck" to true))
            var attempted = 0
            var reliableRejections = 0
            var transportFailures = 0
            var ambiguousResponses = 0
            var sessionChanges = 0
            val baseCookies = parseCookies(initial.headers["set-cookie"])
            for (pair in credentials) {
                control.check()
                enforceAttemptSpacing()
                control.check()
                attempted++
                val response = if (isBasic) {
                    val token = Base64.getEncoder().encodeToString(
                        "${pair.username}:${pair.password}".toByteArray(StandardCharsets.UTF_8),
                    )
                    runCatching {
                        httpRequest(
                            wifi, port, useTls, "GET", initial.path,
                            mapOf("Authorization" to "Basic $token"), null, control,
                        )
                    }.getOrNull()
                } else if (form != null) {
                    val fields = LinkedHashMap(form.hiddenFields)
                    fields[form.usernameField] = pair.username
                    fields[form.passwordField] = pair.password
                    val encoded = fields.entries.joinToString("&") { (key, value) ->
                        "${URLEncoder.encode(key, "UTF-8")}=${URLEncoder.encode(value, "UTF-8")}"
                    }
                    val headers = mutableMapOf("Content-Type" to "application/x-www-form-urlencoded")
                    if (baseCookies.isNotEmpty()) {
                        headers["Cookie"] = baseCookies.entries.joinToString("; ") { "${it.key}=${it.value}" }
                    }
                    headers["Referer"] = "${if (useTls) "https" else "http"}://$gateway${initial.path}"
                    runCatching {
                        httpRequest(wifi, port, useTls, "POST", form.actionPath, headers, encoded, control)
                    }.getOrNull()
                } else null

                if (response == null) {
                    transportFailures++
                    emit("progress", mapOf("completed" to attempted, "total" to credentials.size))
                    continue
                }
                val newCookies = parseCookies(response.headers["set-cookie"])
                val hasNewSession = newCookies.any { (key, value) ->
                    value.isNotEmpty() && value != "deleted" && baseCookies[key] != value
                }
                if (hasNewSession) sessionChanges++
                val location = response.headers["location"]
                val safeRedirect = location == null || isGatewayUrl(location, gateway, port, useTls)
                if (!safeRedirect) {
                    throw NetGuardException("FOREIGN_SUBNET_REJECTED", "Router redirected to a non-gateway URL.")
                }
                val loginRedirect = response.status in 300..399 && location != null &&
                    (location.contains("login", true) || location.contains("logon", true) || location.contains("error", true))
                val noPasswordForm = !Regex("(?i)type\\s*=\\s*[\"']?password").containsMatchIn(response.body)
                val explicitRejection = response.status == 401 || response.status == 403 ||
                    response.body.contains("incorrect password", true) ||
                    response.body.contains("invalid password", true) ||
                    response.body.contains("wrong password", true) ||
                    response.body.contains("login failed", true) ||
                    response.body.contains("authentication failed", true)
                val succeeded = if (isBasic) {
                    val successfulRedirect = response.status in 300..399 && location != null && !loginRedirect
                    val changedAuthenticatedPage = response.status in 200..299 && noPasswordForm &&
                        !explicitRejection && response.body != initial.body &&
                        (hasNewSession || initial.status == 401 || initial.status == 403)
                    !explicitRejection && !response.headers.containsKey("www-authenticate") &&
                        (successfulRedirect || changedAuthenticatedPage)
                } else {
                    val successfulRedirect = response.status in 300..399 && location != null && !loginRedirect
                    !explicitRejection && (successfulRedirect || (response.status in 200..299 && hasNewSession && noPasswordForm))
                }
                if (succeeded) {
                    val check = AuditCheck(
                        "router.default_credentials", "fail", "critical",
                        mapOf(
                            "testedAttempts" to attempted,
                            "username" to pair.username,
                            "method" to if (isBasic) "http-basic" else "http-form",
                            // The matching password is deliberately never emitted or persisted.
                            "credentialRedacted" to true,
                        ),
                    )
                    emit("progress", mapOf("completed" to attempted, "total" to credentials.size))
                    return@withContext check
                }
                val reliablyRejected = explicitRejection || loginRedirect ||
                    (isBasic && response.headers.containsKey("www-authenticate")) ||
                    (!isBasic && response.status in 200..299 && !noPasswordForm)
                if (reliablyRejected) reliableRejections++ else ambiguousResponses++
                emit("progress", mapOf("completed" to attempted, "total" to credentials.size))
            }
            // Only a complete list of explicit rejections is a pass. Timeouts, unusual pages,
            // rotating anonymous cookies, and unsupported status codes remain inconclusive.
            if (attempted == credentials.size && reliableRejections == credentials.size &&
                transportFailures == 0 && ambiguousResponses == 0 && sessionChanges == 0
            ) {
                AuditCheck(
                    "router.default_credentials", "pass", "none",
                    mapOf(
                        "testedAttempts" to attempted,
                        "method" to if (isBasic) "http-basic" else "http-form",
                        "sessionChanges" to sessionChanges,
                    ),
                )
            } else {
                AuditCheck(
                    "router.default_credentials", "warn", "low",
                    mapOf(
                        "testedAttempts" to attempted,
                        "reliableRejections" to reliableRejections,
                        "transportFailures" to transportFailures,
                        "ambiguousResponses" to ambiguousResponses,
                        "sessionChanges" to sessionChanges,
                        "inconclusive" to true,
                        "reason" to "inconclusive",
                    ),
                )
            }
        } finally {
            credentialCheckRunning.set(false)
        }
    }

    private fun loadBundledCredentials(): List<CredentialPair> {
        val root = JSONObject(String(loadAsset("assets/data/default_credentials.json"), StandardCharsets.UTF_8))
        val array = root.getJSONArray("credentials")
        require(root.optInt("maximumAttempts", 10) <= 10 && array.length() <= 10) {
            "Bundled credentials exceed the hard limit of 10."
        }
        return (0 until minOf(array.length(), 10)).map { index ->
            val item = array.getJSONObject(index)
            CredentialPair(item.getString("username").take(64), item.getString("password").take(64))
        }
    }

    private suspend fun enforceAttemptSpacing() {
        while (true) {
            val now = System.currentTimeMillis()
            val previous = lastCredentialAttempt.get()
            val wait = 2000L - (now - previous)
            if (wait <= 0 && lastCredentialAttempt.compareAndSet(previous, now)) return
            delay(wait.coerceIn(50, 2000))
        }
    }

    private fun httpRequest(
        wifi: WifiContext,
        port: Int,
        tls: Boolean,
        method: String,
        path: String,
        headers: Map<String, String>,
        body: String?,
        control: ScanControl,
    ): RawHttpResponse {
        val gateway = wifi.snapshot.gatewayIp
        NetworkSafety.requireAllowedTarget(wifi.snapshot, gateway, gatewayOnly = true)
        if (!path.startsWith("/") || path.contains("\r") || path.contains("\n")) {
            throw NetGuardException("INVALID_ROUTER_PATH", "Unsafe router URL rejected.")
        }
        val socket = wifi.network.socketFactory.createSocket()
        control.register(socket)
        var active: Socket = socket
        try {
            socket.connect(java.net.InetSocketAddress(gateway, port), 2000)
            socket.soTimeout = 2000
            if (tls) {
                active = HttpsURLConnection.getDefaultSSLSocketFactory().createSocket(socket, gateway, port, true) as SSLSocket
                active.soTimeout = 2000
                (active as SSLSocket).startHandshake()
            }
            val bodyBytes = body?.toByteArray(StandardCharsets.UTF_8) ?: ByteArray(0)
            val request = buildString {
                append("$method $path HTTP/1.1\r\n")
                append("Host: $gateway${if (port != 80 && port != 443) ":$port" else ""}\r\n")
                append("User-Agent: NetGuard-Owner-Router-Check/1.0\r\n")
                append("Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.1\r\n")
                append("Accept-Encoding: identity\r\n")
                append("Connection: close\r\n")
                headers.forEach { (key, value) ->
                    if (!key.contains('\n') && !value.contains('\n') && !value.contains('\r')) {
                        append("$key: $value\r\n")
                    }
                }
                if (body != null) append("Content-Length: ${bodyBytes.size}\r\n")
                append("\r\n")
            }
            active.getOutputStream().write(request.toByteArray(StandardCharsets.ISO_8859_1))
            if (bodyBytes.isNotEmpty()) active.getOutputStream().write(bodyBytes)
            active.getOutputStream().flush()
            val raw = readAtMost(active, 96 * 1024)
            val headerEnd = findHeaderEnd(raw)
            if (headerEnd < 0) throw NetGuardException("ROUTER_HTTP_ERROR", "Malformed router HTTP response.")
            val headerText = String(raw, 0, headerEnd, StandardCharsets.ISO_8859_1)
            val lines = headerText.split("\r\n", "\n")
            val status = lines.firstOrNull()?.split(' ')?.getOrNull(1)?.toIntOrNull()
                ?: throw NetGuardException("ROUTER_HTTP_ERROR", "Missing router HTTP status.")
            val parsedHeaders = mutableMapOf<String, String>()
            lines.drop(1).forEach { line ->
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val key = line.substring(0, colon).trim().lowercase(Locale.US)
                    val value = line.substring(colon + 1).trim()
                    parsedHeaders[key] = if (parsedHeaders.containsKey(key)) "${parsedHeaders[key]}, $value" else value
                }
            }
            val hasCrLfSeparator = headerEnd + 3 < raw.size &&
                raw[headerEnd] == 13.toByte() && raw[headerEnd + 1] == 10.toByte() &&
                raw[headerEnd + 2] == 13.toByte() && raw[headerEnd + 3] == 10.toByte()
            val bodyStart = headerEnd + if (hasCrLfSeparator) 4 else 2
            var bodyData = raw.copyOfRange(bodyStart.coerceAtMost(raw.size), raw.size)
            if (parsedHeaders["transfer-encoding"]?.contains("chunked", true) == true) {
                bodyData = decodeChunked(bodyData)
            }
            val contentLength = parsedHeaders["content-length"]?.toIntOrNull()
            if (contentLength != null && contentLength >= 0 && bodyData.size > contentLength) {
                bodyData = bodyData.copyOf(contentLength)
            }
            return RawHttpResponse(
                status,
                parsedHeaders,
                String(bodyData.take(65536).toByteArray(), StandardCharsets.ISO_8859_1),
                path,
            )
        } finally {
            control.unregister(socket)
            runCatching { active.close() }
            runCatching { socket.close() }
        }
    }

    private fun readAtMost(socket: Socket, maximum: Int): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (output.size() < maximum) {
            val read = try {
                socket.getInputStream().read(buffer, 0, minOf(buffer.size, maximum - output.size()))
            } catch (_: java.net.SocketTimeoutException) {
                break
            }
            if (read < 0) break
            output.write(buffer, 0, read)
            // Headers plus a complete small document are enough; keep reading until EOF/timeout for POST responses.
        }
        return output.toByteArray()
    }

    private fun findHeaderEnd(bytes: ByteArray): Int {
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == 13.toByte() && bytes[i + 1] == 10.toByte() &&
                bytes[i + 2] == 13.toByte() && bytes[i + 3] == 10.toByte()
            ) return i
        }
        for (i in 0 until bytes.size - 1) {
            if (bytes[i] == 10.toByte() && bytes[i + 1] == 10.toByte()) return i
        }
        return -1
    }

    private fun decodeChunked(input: ByteArray): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        var cursor = 0
        while (cursor < input.size && output.size() < 65536) {
            var lineEnd = cursor
            while (lineEnd + 1 < input.size && !(input[lineEnd] == 13.toByte() && input[lineEnd + 1] == 10.toByte())) lineEnd++
            if (lineEnd + 1 >= input.size) break
            val sizeText = String(input, cursor, lineEnd - cursor, StandardCharsets.US_ASCII).substringBefore(';').trim()
            val size = sizeText.toIntOrNull(16) ?: break
            cursor = lineEnd + 2
            if (size == 0) break
            val count = minOf(size, input.size - cursor, 65536 - output.size())
            output.write(input, cursor, count)
            cursor += size + 2
        }
        return output.toByteArray()
    }

    private fun detectRouterDetails(
        http: RawHttpResponse?,
        https: RawHttpResponse?,
        upnp: List<DiscoveryHit>,
    ): AuditCheck {
        val response = http ?: https
        val title = response?.body?.let {
            Regex("(?is)<title[^>]*>(.*?)</title>").find(it)?.groupValues?.get(1)
                ?.replace(Regex("<[^>]+>"), "")?.trim()?.take(100)
        }
        val server = response?.let { it.headers["server"] } ?: upnp.firstNotNullOfOrNull { it.server }
        val searchable = listOfNotNull(title, server, upnp.joinToString(" ") { it.service.orEmpty() })
            .joinToString(" ")
        val vendors = linkedMapOf(
            "tp-link" to Triple("TP-Link", "https://www.tp-link.com/support/download/", Regex("(?i)TL-[A-Z0-9._-]+|Archer\\s+[A-Z0-9._-]+")),
            "netgear" to Triple("NETGEAR", "https://www.netgear.com/support/", Regex("(?i)[A-Z]{1,4}[0-9]{3,5}[A-Z0-9-]*")),
            "d-link" to Triple("D-Link", "https://support.dlink.com/", Regex("(?i)D(?:IR|SL|AP)-[A-Z0-9._-]+")),
            "asus" to Triple("ASUS", "https://www.asus.com/support/", Regex("(?i)(?:RT|DSL|GT|ZenWiFi)-[A-Z0-9._-]+")),
            "linksys" to Triple("Linksys", "https://www.linksys.com/support/", Regex("(?i)(?:EA|WRT|E)[0-9]{3,5}[A-Z0-9-]*")),
            "mikrotik" to Triple("MikroTik", "https://mikrotik.com/download", Regex("(?i)RouterOS[/ v]*[0-9][A-Za-z0-9._-]*")),
            "ubiquiti" to Triple("Ubiquiti", "https://ui.com/download", Regex("(?i)UniFi\\s+[A-Za-z0-9._-]+")),
            "huawei" to Triple("Huawei", "https://consumer.huawei.com/en/support/routers/", Regex("(?i)(?:HG|EG|B)[0-9]{3}[A-Za-z0-9._-]*")),
            "zte" to Triple("ZTE", "https://www.zte.com.cn/global/support", Regex("(?i)ZXHN\\s+[A-Za-z0-9._-]+")),
            "avm" to Triple("AVM FRITZ!Box", "https://en.avm.de/service/update/", Regex("(?i)FRITZ!Box\\s+[A-Za-z0-9._-]+")),
            "fritz" to Triple("AVM FRITZ!Box", "https://en.avm.de/service/update/", Regex("(?i)FRITZ!Box\\s+[A-Za-z0-9._-]+")),
        )
        val match = vendors.entries.firstOrNull { searchable.contains(it.key, true) }
        val vendor = match?.value?.first
        val model = match?.value?.third?.find(searchable)?.value?.take(80)
            ?: title?.takeIf { it.length <= 60 }
        val firmware = Regex("(?i)(?:firmware|fw[ _-]?version|RouterOS)[\\s:/_-]*v?([0-9][A-Za-z0-9._-]{1,32})")
            .find(searchable)?.groupValues?.get(1)
        val identified = vendor != null || server != null || title != null
        return AuditCheck(
            "router.firmware",
            if (identified) "pass" else "warn",
            "info",
            mapOf(
                "vendor" to vendor,
                "model" to model,
                "firmware" to firmware,
                "server" to server?.take(160),
                "title" to title,
                "updateUrl" to (match?.value?.second ?: "https://www.cisa.gov/secure-our-world/update-software"),
                "identified" to identified,
            ),
        )
    }

    private data class LoginForm(
        val actionPath: String,
        val usernameField: String,
        val passwordField: String,
        val hiddenFields: Map<String, String>,
    )

    private fun findPasswordForm(
        html: String,
        gateway: String,
        port: Int,
        tls: Boolean,
        basePath: String,
    ): LoginForm? {
        val forms = Regex("(?is)<form\\b[^>]*>.*?</form>").findAll(html)
        for (formMatch in forms) {
            val formText = formMatch.value
            if (!Regex("(?is)<input\\b[^>]*type\\s*=\\s*(?:[\"']?password)").containsMatchIn(formText)) continue
            val openingTag = Regex("(?is)<form\\b[^>]*>").find(formText)?.value ?: continue
            val formAttrs = attributes(openingTag)
            val method = formAttrs["method"]?.lowercase(Locale.US) ?: "get"
            if (method != "post") return null
            if (formAttrs["enctype"]?.contains("multipart", true) == true) return null
            val rawAction = htmlUnescape(formAttrs["action"].orEmpty().ifBlank { basePath })
            val base = URI("${if (tls) "https" else "http"}://$gateway${if (port !in listOf(80, 443)) ":$port" else ""}$basePath")
            val resolved = try {
                base.resolve(rawAction)
            } catch (_: Exception) {
                return null
            }
            if (!isGatewayUrl(resolved.toString(), gateway, port, tls)) return null
            val actionPath = ((resolved.rawPath ?: "/").ifBlank { "/" }) + (resolved.rawQuery?.let { "?$it" } ?: "")
            var username: String? = null
            var password: String? = null
            val hidden = linkedMapOf<String, String>()
            val inputs = Regex("(?is)<input\\b[^>]*>").findAll(formText)
            for (input in inputs) {
                val attrs = attributes(input.value)
                if (attrs.containsKey("disabled")) continue
                val name = attrs["name"]?.takeIf { it.length <= 80 } ?: continue
                val type = attrs["type"]?.lowercase(Locale.US) ?: "text"
                val value = htmlUnescape(attrs["value"].orEmpty())
                when {
                    type == "password" && password == null -> password = name
                    type == "hidden" -> hidden[name] = value.take(1024)
                    username == null && (type in listOf("text", "email") ||
                        Regex("(?i)user|login|account").containsMatchIn(name)) -> username = name
                }
            }
            if (username != null && password != null && hidden.size <= 12) {
                return LoginForm(actionPath, username!!, password!!, hidden)
            }
        }
        return null
    }

    private fun attributes(tag: String): Map<String, String> {
        val result = mutableMapOf<String, String>()
        val regex = Regex("(?i)([a-z_:][-a-z0-9_:.]*)(?:\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+)))?")
        for (match in regex.findAll(tag)) {
            val key = match.groupValues[1].lowercase(Locale.US)
            if (key in listOf("form", "input", "/form")) continue
            val value = match.groupValues.drop(2).firstOrNull { it.isNotEmpty() }.orEmpty()
            result[key] = value
        }
        return result
    }

    private fun htmlUnescape(value: String): String = value
        .replace("&amp;", "&", true)
        .replace("&quot;", "\"", true)
        .replace("&#39;", "'", true)
        .replace("&lt;", "<", true)
        .replace("&gt;", ">", true)

    private fun isGatewayUrl(url: String, gateway: String, port: Int, tls: Boolean): Boolean {
        val candidate = url.trim()
        if (candidate.isEmpty() || candidate.length > 2048 || candidate.contains('\\') ||
            candidate.any { it.code < 0x20 || it.code == 0x7F }
        ) return false
        return try {
            val hasScheme = Regex("^[A-Za-z][A-Za-z0-9+.-]*:").containsMatchIn(candidate)
            if (!hasScheme && !candidate.startsWith("//")) {
                // Root-relative, path-relative, query-only and fragment-only references.
                return true
            }
            val expectedScheme = if (tls) "https" else "http"
            val uri = if (candidate.startsWith("//")) URI("$expectedScheme:$candidate") else URI(candidate)
            val scheme = uri.scheme?.lowercase(Locale.US)
            if (scheme !in setOf("http", "https") || uri.rawPath == null) return false
            val actualPort = if (uri.port == -1) if (scheme == "https") 443 else 80 else uri.port
            uri.host.equals(gateway, ignoreCase = true) && uri.userInfo == null &&
                (actualPort == port || actualPort in setOf(80, 443))
        } catch (_: Exception) {
            false
        }
    }

    private fun parseCookies(header: String?): Map<String, String> {
        if (header.isNullOrBlank()) return emptyMap()
        // Multiple Set-Cookie fields were comma-joined; Expires commas are ignored by taking simple cookie pairs.
        return Regex("(?:^|,\\s*)([A-Za-z0-9_-]+)=([^;,\"]+)").findAll(header)
            .filterNot { it.groupValues[1].equals("Expires", true) }
            .associate { it.groupValues[1] to URLDecoder.decode(it.groupValues[2], "UTF-8") }
    }

    companion object {
        const val REQUIRED_CONFIRMATION = "OWNER_CONFIRMED"
        private val credentialCheckRunning = AtomicBoolean(false)
        private val lastCredentialAttempt = AtomicLong(0)
    }
}
