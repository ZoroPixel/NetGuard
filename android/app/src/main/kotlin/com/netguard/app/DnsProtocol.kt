package com.netguard.app

import java.io.ByteArrayOutputStream
import java.net.IDN
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Locale

data class DnsQuestion(val name: String, val type: Int, val dnsClass: Int, val endOffset: Int)

/** Small DNS wire-format codec for A/AAAA lookups and local DNS proxy responses. */
object DnsProtocol {
    private val random = SecureRandom()

    fun normalizeDomain(value: String): String? {
        val withoutRoot = value.trim().removeSuffix(".")
        if (withoutRoot.endsWith('.')) return null
        val trimmed = withoutRoot.removePrefix("*.")
        if (trimmed.isEmpty() || trimmed.length > 253 || trimmed.contains("..") ||
            Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$").matches(trimmed)
        ) return null
        return try {
            val ascii = IDN.toASCII(trimmed, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.US)
            if (ascii.length > 253 || ascii.split('.').any { it.isEmpty() || it.length > 63 }) null else ascii
        } catch (_: Exception) {
            null
        }
    }

    fun buildQuery(domain: String, type: Int = 1, id: Int = random.nextInt(65536)): ByteArray {
        val normalized = normalizeDomain(domain)
            ?: throw NetGuardException("INVALID_DOMAIN", "Invalid DNS name.")
        val output = ByteArrayOutputStream()
        val header = ByteBuffer.allocate(12)
        header.putShort(id.toShort())
        header.putShort(0x0100.toShort()) // recursion desired
        header.putShort(1)
        header.putShort(0)
        header.putShort(0)
        header.putShort(0)
        output.write(header.array())
        for (label in normalized.split('.')) {
            val bytes = label.toByteArray(StandardCharsets.US_ASCII)
            output.write(bytes.size)
            output.write(bytes)
        }
        output.write(0)
        output.write(type shr 8)
        output.write(type and 0xFF)
        output.write(0)
        output.write(1) // IN
        return output.toByteArray()
    }

    fun transactionId(message: ByteArray): Int =
        if (message.size < 2) 0 else (message.u8(0) shl 8) or message.u8(1)

    fun isStandardSingleQuestionQuery(message: ByteArray): Boolean {
        if (message.size < 12) return false
        val flags = readU16(message, 2) ?: return false
        return (flags and 0x8000) == 0 && (flags and 0x7800) == 0 && readU16(message, 4) == 1
    }

    fun responseCode(message: ByteArray): Int = (readU16(message, 2) ?: 0x0F) and 0x0F

    fun matchesFirstQuestion(query: ByteArray, response: ByteArray): Boolean {
        val expected = firstQuestion(query) ?: return false
        val actual = firstQuestion(response) ?: return false
        return expected.name == actual.name && expected.type == actual.type && expected.dnsClass == actual.dnsClass
    }

    fun withTransactionId(message: ByteArray, id: Int): ByteArray = message.clone().also {
        it[0] = (id shr 8).toByte()
        it[1] = id.toByte()
    }

    fun firstQuestion(message: ByteArray, offset: Int = 0, length: Int = message.size): DnsQuestion? {
        if (length < 12 || offset < 0 || offset + length > message.size) return null
        val qdCount = readU16(message, offset + 4) ?: return null
        if (qdCount < 1) return null
        val nameResult = readName(message, offset + 12, offset, offset + length) ?: return null
        val name = nameResult.first
        val next = nameResult.second
        if (next + 4 > offset + length) return null
        val type = readU16(message, next) ?: return null
        val dnsClass = readU16(message, next + 2) ?: return null
        return DnsQuestion(name, type, dnsClass, next + 4 - offset)
    }

    fun buildErrorResponse(query: ByteArray, rcode: Int = 3): ByteArray {
        val question = firstQuestion(query)
        val id = transactionId(query)
        val output = ByteArrayOutputStream()
        val header = ByteBuffer.allocate(12)
        header.putShort(id.toShort())
        header.putShort((0x8180 or (rcode and 0x0F)).toShort())
        header.putShort(if (question != null) 1 else 0)
        header.putShort(0)
        header.putShort(0)
        header.putShort(0)
        output.write(header.array())
        if (question != null && question.endOffset <= query.size) {
            output.write(query, 12, question.endOffset - 12)
        }
        return output.toByteArray()
    }

    fun parseAddresses(message: ByteArray, expectedId: Int, requestedType: Int = 1): List<String> {
        if (message.size < 12 || transactionId(message) != expectedId) return emptyList()
        val flags = readU16(message, 2) ?: return emptyList()
        if ((flags and 0x8000) == 0 || (flags and 0x000F) != 0) return emptyList()
        val qd = readU16(message, 4) ?: return emptyList()
        val an = readU16(message, 6) ?: return emptyList()
        var cursor = 12
        repeat(qd) {
            cursor = skipName(message, cursor) ?: return emptyList()
            if (cursor + 4 > message.size) return emptyList()
            cursor += 4
        }
        val addresses = linkedSetOf<String>()
        repeat(an) {
            cursor = skipName(message, cursor) ?: return emptyList()
            if (cursor + 10 > message.size) return emptyList()
            val type = readU16(message, cursor) ?: return emptyList()
            val dataLength = readU16(message, cursor + 8) ?: return emptyList()
            val dataStart = cursor + 10
            if (dataStart + dataLength > message.size) return emptyList()
            if (type == requestedType && type == 1 && dataLength == 4) {
                addresses.add(
                    "${message.u8(dataStart)}.${message.u8(dataStart + 1)}." +
                        "${message.u8(dataStart + 2)}.${message.u8(dataStart + 3)}",
                )
            } else if (type == requestedType && type == 28 && dataLength == 16) {
                val parts = (0 until 8).map { index ->
                    ((message.u8(dataStart + index * 2) shl 8) or message.u8(dataStart + index * 2 + 1))
                        .toString(16)
                }
                addresses.add(java.net.InetAddress.getByAddress(
                    message.copyOfRange(dataStart, dataStart + 16),
                ).hostAddress ?: parts.joinToString(":"))
            }
            cursor = dataStart + dataLength
        }
        return addresses.toList()
    }

    fun cacheTtlSeconds(message: ByteArray): Long {
        if (message.size < 12) return 60
        val qd = readU16(message, 4) ?: return 60
        val counts = listOf(6, 8, 10).mapNotNull { readU16(message, it) }
        var cursor = 12
        repeat(qd) {
            cursor = skipName(message, cursor) ?: return 60
            if (cursor + 4 > message.size) return 60
            cursor += 4
        }
        var minimum = 300L
        for (count in counts) {
            repeat(count) {
                cursor = skipName(message, cursor) ?: return 60
                if (cursor + 10 > message.size) return 60
                val ttl = ((message.u8(cursor + 4).toLong() shl 24) or
                    (message.u8(cursor + 5).toLong() shl 16) or
                    (message.u8(cursor + 6).toLong() shl 8) or
                    message.u8(cursor + 7).toLong())
                minimum = minOf(minimum, ttl)
                val length = readU16(message, cursor + 8) ?: return 60
                cursor += 10 + length
                if (cursor > message.size) return 60
            }
        }
        return minimum.coerceIn(30, 300)
    }

    private fun readName(
        message: ByteArray,
        start: Int,
        messageStart: Int,
        messageEnd: Int,
    ): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var cursor = start
        var nextOffset = -1
        var jumps = 0
        val visited = mutableSetOf<Int>()
        while (cursor < messageEnd && jumps < 64) {
            val length = message.u8(cursor)
            when {
                length == 0 -> {
                    if (nextOffset < 0) nextOffset = cursor + 1
                    val normalized = normalizeQuestionName(labels) ?: return null
                    return normalized to nextOffset
                }
                (length and 0xC0) == 0xC0 -> {
                    if (cursor + 1 >= messageEnd) return null
                    val pointer = ((length and 0x3F) shl 8) or message.u8(cursor + 1)
                    val target = messageStart + pointer
                    if (target >= messageEnd || !visited.add(target)) return null
                    if (nextOffset < 0) nextOffset = cursor + 2
                    cursor = target
                    jumps++
                }
                (length and 0xC0) != 0 || length > 63 -> return null
                else -> {
                    if (cursor + 1 + length > messageEnd) return null
                    val label = String(message, cursor + 1, length, StandardCharsets.US_ASCII)
                    labels.add(label)
                    cursor += 1 + length
                }
            }
        }
        return null
    }

    private fun skipName(message: ByteArray, start: Int): Int? {
        var cursor = start
        var steps = 0
        while (cursor < message.size && steps++ < 128) {
            when (val length = message.u8(cursor)) {
                0 -> return cursor + 1
                else -> {
                    if ((length and 0xC0) == 0xC0) return if (cursor + 1 < message.size) cursor + 2 else null
                    if (length > 63) return null
                    cursor += 1 + length
                }
            }
        }
        return null
    }

    fun truncateForUdp(query: ByteArray, response: ByteArray): ByteArray {
        val question = firstQuestion(query) ?: return response
        val limit = advertisedUdpSize(query, question)
        if (response.size <= limit) return response
        val output = ByteArrayOutputStream()
        val header = ByteBuffer.allocate(12)
        header.putShort(transactionId(query).toShort())
        val flags = (readU16(response, 2) ?: 0x8180) or 0x0200
        header.putShort(flags.toShort())
        header.putShort(1)
        header.putShort(0)
        header.putShort(0)
        header.putShort(0)
        output.write(header.array())
        output.write(query, 12, question.endOffset - 12)
        return output.toByteArray()
    }

    private fun advertisedUdpSize(query: ByteArray, question: DnsQuestion): Int {
        val additional = readU16(query, 10) ?: return 512
        if (additional == 0) return 512
        var cursor = question.endOffset
        val counts = listOfNotNull(readU16(query, 4), readU16(query, 6), readU16(query, 8))
        // Skip the original question and any answer/authority records before OPT.
        cursor = skipName(query, 12) ?: return 512
        if (cursor + 4 > query.size) return 512
        cursor += 4
        for (count in counts.drop(1)) {
            repeat(count) {
                cursor = skipName(query, cursor) ?: return 512
                if (cursor + 10 > query.size) return 512
                val length = readU16(query, cursor + 8) ?: return 512
                cursor += 10 + length
            }
        }
        repeat(additional) {
            cursor = skipName(query, cursor) ?: return 512
            if (cursor + 10 > query.size) return 512
            val type = readU16(query, cursor) ?: return 512
            val udpSize = readU16(query, cursor + 2) ?: return 512
            val length = readU16(query, cursor + 8) ?: return 512
            // Keep the complete IPv4+UDP datagram below the 1500-byte TUN MTU; larger answers
            // receive TC=1 and retry over the segmented local TCP-DNS path.
            if (type == 41) return udpSize.coerceIn(512, 1452)
            cursor += 10 + length
        }
        return 512
    }

    private fun normalizeQuestionName(labels: List<String>): String? {
        if (labels.isEmpty() || labels.any { label ->
                label.isEmpty() || label.length > 63 ||
                    label.any { char -> !(char.isLetterOrDigit() || char == '-' || char == '_' || char == '*') }
            }
        ) return null
        val joined = labels.joinToString(".").lowercase(Locale.US)
        return if (joined.length <= 253) joined else null
    }

    fun ByteArray.u8(index: Int): Int = this[index].toInt() and 0xFF

    private fun readU16(message: ByteArray, offset: Int): Int? =
        if (offset < 0 || offset + 1 >= message.size) null else (message.u8(offset) shl 8) or message.u8(offset + 1)
}
