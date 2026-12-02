package com.adblocker.app.engine

/**
 * Pure on-device DNS UDP packet parser and response synthesizer.
 * Operates without external proxy servers.
 */
object DnsParser {

    const val TYPE_A = 1
    const val TYPE_AAAA = 28

    private const val BLOCKED_TTL_SECONDS = 300
    private const val MIN_CACHE_TTL_SECONDS = 30
    private const val MAX_CACHE_TTL_SECONDS = 1800
    private const val NEGATIVE_CACHE_TTL_SECONDS = 30
    private const val NODATA_CACHE_TTL_SECONDS = 60

    /**
     * Extracts the requested domain name and QTYPE from a raw DNS query packet.
     */
    fun extractDomainName(data: ByteArray, offset: Int, length: Int): Pair<String, Int>? {
        if (offset < 0 || length < 12 || offset + length > data.size) return null

        // Only process DNS queries (QR bit == 0)
        if ((data[offset + 2].toInt() and 0x80) != 0) return null

        val qdCount = ((data[offset + 4].toInt() and 0xFF) shl 8) or (data[offset + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        var pos = offset + 12
        val end = offset + length
        val domain = StringBuilder(32)

        while (pos < end) {
            val labelLen = data[pos].toInt() and 0xFF
            pos++

            if (labelLen == 0) break
            if ((labelLen and 0xC0) == 0xC0) {
                if (pos >= end) return null
                pos++
                break
            }
            if (labelLen > 63 || pos + labelLen > end) return null

            if (domain.isNotEmpty()) domain.append('.')
            for (i in 0 until labelLen) {
                domain.append((data[pos + i].toInt() and 0xFF).toChar())
            }
            pos += labelLen
        }

        if (domain.isEmpty()) return null

        val qType = if (pos + 2 <= end) {
            ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        } else {
            TYPE_A
        }

        return Pair(domain.toString(), qType)
    }

    /**
     * Builds a QTYPE-appropriate DNS sinkhole response:
     * - A (1): 0.0.0.0
     * - AAAA (28): ::
     * - Other (HTTPS/SVCB/TXT/etc.): NOERROR with 0 answers (NODATA) so resolvers do not retry.
     */
    fun buildBlockedResponse(
        queryPacket: ByteArray,
        offset: Int,
        length: Int,
        qType: Int = TYPE_A
    ): ByteArray {
        if (offset < 0 || length < 12 || offset + length > queryPacket.size) return ByteArray(0)

        val end = offset + length
        val qStart = offset + 12
        var qPos = qStart

        while (qPos < end) {
            val len = queryPacket[qPos].toInt() and 0xFF
            qPos++
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (qPos >= end) return ByteArray(0)
                qPos++
                break
            }
            qPos += len
            if (qPos > end) return ByteArray(0)
        }

        val qEnd = qPos + 4 // Include QTYPE (2) and QCLASS (2)
        if (qEnd > end) return ByteArray(0)
        val qLength = qEnd - qStart

        val answerLength = when (qType) {
            TYPE_A -> 16
            TYPE_AAAA -> 28
            else -> 0
        }

        val resp = ByteArray(12 + qLength + answerLength)

        // 1. Transaction ID (2 bytes)
        resp[0] = queryPacket[offset]
        resp[1] = queryPacket[offset + 1]

        // 2. Flags: QR=1, preserve RD bit from query, RA=1, RCODE=0 (NOERROR)
        val rdBit = queryPacket[offset + 2].toInt() and 0x01
        resp[2] = (0x80 or rdBit).toByte()
        resp[3] = 0x80.toByte()

        // 3. QDCOUNT = 1, ANCOUNT = 1 (for A/AAAA) or 0 (NODATA), NSCOUNT = 0, ARCOUNT = 0
        resp[4] = 0x00
        resp[5] = 0x01
        resp[6] = 0x00
        resp[7] = if (answerLength > 0) 0x01 else 0x00
        resp[8] = 0x00
        resp[9] = 0x00
        resp[10] = 0x00
        resp[11] = 0x00

        // 4. Copy original Question section
        System.arraycopy(queryPacket, qStart, resp, 12, qLength)

        // 5. Answer section (for A and AAAA)
        if (answerLength > 0) {
            val aOffset = 12 + qLength
            // Name pointer to offset 12 (0xC00C)
            resp[aOffset] = 0xC0.toByte()
            resp[aOffset + 1] = 0x0C.toByte()

            // Type
            resp[aOffset + 2] = ((qType shr 8) and 0xFF).toByte()
            resp[aOffset + 3] = (qType and 0xFF).toByte()

            // Class IN (0x0001)
            resp[aOffset + 4] = 0x00
            resp[aOffset + 5] = 0x01

            // TTL = 300s (0x0000012C)
            resp[aOffset + 6] = ((BLOCKED_TTL_SECONDS shr 24) and 0xFF).toByte()
            resp[aOffset + 7] = ((BLOCKED_TTL_SECONDS shr 16) and 0xFF).toByte()
            resp[aOffset + 8] = ((BLOCKED_TTL_SECONDS shr 8) and 0xFF).toByte()
            resp[aOffset + 9] = (BLOCKED_TTL_SECONDS and 0xFF).toByte()

            if (qType == TYPE_A) {
                // RDLENGTH = 4, RDATA = 0.0.0.0 (already zero-initialized)
                resp[aOffset + 10] = 0x00
                resp[aOffset + 11] = 0x04
            } else {
                // RDLENGTH = 16, RDATA = :: (already zero-initialized)
                resp[aOffset + 10] = 0x00
                resp[aOffset + 11] = 0x10
            }
        }

        return resp
    }

    /**
     * Extracts a bounded cache TTL in seconds from an upstream DNS response.
     * Returns 0 if the response should not be cached (e.g., SERVFAIL, truncated, or malformed).
     */
    fun extractCacheTtlSeconds(packet: ByteArray, length: Int = packet.size): Int {
        if (length < 12 || length > packet.size) return 0

        // Must be a DNS response (QR == 1) and not truncated (TC == 0)
        val flagsHigh = packet[2].toInt() and 0xFF
        if ((flagsHigh and 0x80) == 0 || (flagsHigh and 0x02) != 0) return 0

        val rcode = packet[3].toInt() and 0x0F
        if (rcode == 3) return NEGATIVE_CACHE_TTL_SECONDS // NXDOMAIN
        if (rcode != 0) return 0 // Do not cache SERVFAIL / FORMERR / REFUSED

        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)

        if (anCount == 0) return NODATA_CACHE_TTL_SECONDS

        var pos = 12
        for (i in 0 until qdCount) {
            pos = skipDnsName(packet, pos, length)
            if (pos < 0 || pos + 4 > length) return MIN_CACHE_TTL_SECONDS
            pos += 4 // QTYPE + QCLASS
        }

        var minTtl = Int.MAX_VALUE
        for (i in 0 until anCount) {
            pos = skipDnsName(packet, pos, length)
            if (pos < 0 || pos + 10 > length) break

            val ttl = ((packet[pos + 4].toLong() and 0xFF) shl 24) or
                ((packet[pos + 5].toLong() and 0xFF) shl 16) or
                ((packet[pos + 6].toLong() and 0xFF) shl 8) or
                (packet[pos + 7].toLong() and 0xFF)

            val rdLength = ((packet[pos + 8].toInt() and 0xFF) shl 8) or
                (packet[pos + 9].toInt() and 0xFF)

            pos += 10 + rdLength
            if (pos > length) break

            val boundedTtl = ttl.coerceAtMost(MAX_CACHE_TTL_SECONDS.toLong()).toInt()
            if (boundedTtl < minTtl) {
                minTtl = boundedTtl
            }
        }

        if (minTtl == Int.MAX_VALUE) return MIN_CACHE_TTL_SECONDS
        return minTtl.coerceIn(MIN_CACHE_TTL_SECONDS, MAX_CACHE_TTL_SECONDS)
    }

    private fun skipDnsName(data: ByteArray, startPos: Int, end: Int): Int {
        var pos = startPos
        var steps = 0
        while (pos < end && steps < 128) {
            val len = data[pos].toInt() and 0xFF
            pos++
            steps++
            if (len == 0) return pos
            if ((len and 0xC0) == 0xC0) {
                return if (pos < end) pos + 1 else -1
            }
            if (len > 63 || pos + len > end) return -1
            pos += len
        }
        return -1
    }
}
