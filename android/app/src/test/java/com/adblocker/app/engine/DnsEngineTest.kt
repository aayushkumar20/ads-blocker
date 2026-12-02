package com.adblocker.app.engine

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets

class DnsEngineTest {

    private fun buildDnsQuery(
        txId: Int,
        domain: String,
        qType: Int,
        isResponse: Boolean = false
    ): ByteArray {
        val labels = domain.split(".")
        val qNameLen = labels.sumOf { 1 + it.length } + 1
        val packet = ByteArray(12 + qNameLen + 4)

        packet[0] = ((txId shr 8) and 0xFF).toByte()
        packet[1] = (txId and 0xFF).toByte()
        packet[2] = if (isResponse) 0x81.toByte() else 0x01.toByte()
        packet[3] = 0x00
        packet[4] = 0x00
        packet[5] = 0x01 // QDCOUNT = 1

        var pos = 12
        for (label in labels) {
            packet[pos++] = label.length.toByte()
            for (ch in label) {
                packet[pos++] = ch.code.toByte()
            }
        }
        packet[pos++] = 0x00 // End of name
        packet[pos++] = ((qType shr 8) and 0xFF).toByte()
        packet[pos++] = (qType and 0xFF).toByte()
        packet[pos++] = 0x00
        packet[pos] = 0x01 // QCLASS IN

        return packet
    }

    private fun buildDnsResponse(
        txId: Int,
        domain: String,
        qType: Int,
        rcode: Int = 0,
        truncated: Boolean = false,
        answerTtls: List<Int> = emptyList()
    ): ByteArray {
        val query = buildDnsQuery(txId, domain, qType, isResponse = false)
        val answerSize = answerTtls.size * 16
        val resp = ByteArray(query.size + answerSize)
        System.arraycopy(query, 0, resp, 0, query.size)

        resp[2] = (0x81 or (if (truncated) 0x02 else 0x00)).toByte()
        resp[3] = (0x80 or (rcode and 0x0F)).toByte()
        resp[6] = ((answerTtls.size shr 8) and 0xFF).toByte()
        resp[7] = (answerTtls.size and 0xFF).toByte()

        var pos = query.size
        for (ttl in answerTtls) {
            resp[pos++] = 0xC0.toByte()
            resp[pos++] = 0x0C.toByte()
            resp[pos++] = 0x00
            resp[pos++] = 0x01
            resp[pos++] = 0x00
            resp[pos++] = 0x01
            resp[pos++] = ((ttl shr 24) and 0xFF).toByte()
            resp[pos++] = ((ttl shr 16) and 0xFF).toByte()
            resp[pos++] = ((ttl shr 8) and 0xFF).toByte()
            resp[pos++] = (ttl and 0xFF).toByte()
            resp[pos++] = 0x00
            resp[pos++] = 0x04
            resp[pos++] = 93.toByte()
            resp[pos++] = 184.toByte()
            resp[pos++] = 216.toByte()
            resp[pos++] = 34.toByte()
        }
        return resp
    }

    @Test
    fun extractDomainName_parsesQueryAndIgnoresResponse() {
        val query = buildDnsQuery(0x1234, "ads.doubleclick.net", DnsParser.TYPE_AAAA)
        val parsed = DnsParser.extractDomainName(query, 0, query.size)
        assertNotNull(parsed)
        assertEquals("ads.doubleclick.net", parsed!!.first)
        assertEquals(DnsParser.TYPE_AAAA, parsed.second)

        val response = buildDnsQuery(0x1234, "ads.doubleclick.net", DnsParser.TYPE_A, isResponse = true)
        assertNull(DnsParser.extractDomainName(response, 0, response.size))
    }

    @Test
    fun buildBlockedResponse_matchesRequestedQType() {
        // Type A -> 0.0.0.0
        val queryA = buildDnsQuery(0xABCD, "ads.example.com", DnsParser.TYPE_A)
        val respA = DnsParser.buildBlockedResponse(queryA, 0, queryA.size, DnsParser.TYPE_A)
        assertEquals(0xAB.toByte(), respA[0])
        assertEquals(0xCD.toByte(), respA[1])
        assertEquals(1, respA[7].toInt() and 0xFF) // ANCOUNT = 1
        val answerStartA = respA.size - 16
        assertEquals(1, ((respA[answerStartA + 2].toInt() and 0xFF) shl 8) or (respA[answerStartA + 3].toInt() and 0xFF))
        assertEquals(4, ((respA[answerStartA + 10].toInt() and 0xFF) shl 8) or (respA[answerStartA + 11].toInt() and 0xFF))
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), respA.copyOfRange(respA.size - 4, respA.size))

        // Type AAAA -> ::
        val queryAAAA = buildDnsQuery(0xBEEF, "ads.example.com", DnsParser.TYPE_AAAA)
        val respAAAA = DnsParser.buildBlockedResponse(queryAAAA, 0, queryAAAA.size, DnsParser.TYPE_AAAA)
        assertEquals(0xBE.toByte(), respAAAA[0])
        assertEquals(0xEF.toByte(), respAAAA[1])
        assertEquals(1, respAAAA[7].toInt() and 0xFF) // ANCOUNT = 1
        val answerStartAAAA = respAAAA.size - 28
        assertEquals(28, ((respAAAA[answerStartAAAA + 2].toInt() and 0xFF) shl 8) or (respAAAA[answerStartAAAA + 3].toInt() and 0xFF))
        assertEquals(16, ((respAAAA[answerStartAAAA + 10].toInt() and 0xFF) shl 8) or (respAAAA[answerStartAAAA + 11].toInt() and 0xFF))
        assertArrayEquals(ByteArray(16), respAAAA.copyOfRange(respAAAA.size - 16, respAAAA.size))

        // Type HTTPS (65) -> NODATA (ANCOUNT = 0, RCODE = 0)
        val queryHttps = buildDnsQuery(0xCAFE, "ads.example.com", 65)
        val respHttps = DnsParser.buildBlockedResponse(queryHttps, 0, queryHttps.size, 65)
        assertEquals(0xCA.toByte(), respHttps[0])
        assertEquals(0xFE.toByte(), respHttps[1])
        assertEquals(0, respHttps[7].toInt() and 0xFF) // ANCOUNT = 0
        assertEquals(0, respHttps[3].toInt() and 0x0F) // NOERROR
        assertEquals(queryHttps.size, respHttps.size)
    }

    @Test
    fun extractCacheTtlSeconds_clampsAndFiltersErrors() {
        val resp = buildDnsResponse(1, "example.com", DnsParser.TYPE_A, answerTtls = listOf(300, 120))
        assertEquals(120, DnsParser.extractCacheTtlSeconds(resp))

        val lowTtl = buildDnsResponse(1, "example.com", DnsParser.TYPE_A, answerTtls = listOf(5))
        assertEquals(30, DnsParser.extractCacheTtlSeconds(lowTtl))

        val highTtl = buildDnsResponse(1, "example.com", DnsParser.TYPE_A, answerTtls = listOf(86400))
        assertEquals(1800, DnsParser.extractCacheTtlSeconds(highTtl))

        val nxDomain = buildDnsResponse(1, "missing.example.com", DnsParser.TYPE_A, rcode = 3)
        assertEquals(30, DnsParser.extractCacheTtlSeconds(nxDomain))

        val servFail = buildDnsResponse(1, "broken.example.com", DnsParser.TYPE_A, rcode = 2)
        assertEquals(0, DnsParser.extractCacheTtlSeconds(servFail))

        val truncated = buildDnsResponse(1, "big.example.com", DnsParser.TYPE_A, truncated = true, answerTtls = listOf(120))
        assertEquals(0, DnsParser.extractCacheTtlSeconds(truncated))
    }

    @Test
    fun dnsCache_patchesTxIdExpiresAndEvictsLru() {
        var nowMs = 1000L
        val cache = DnsCache(maxEntries = 2, clockMs = { nowMs })
        val resp1 = buildDnsResponse(0x1111, "example.com", DnsParser.TYPE_A, answerTtls = listOf(60))
        val resp2 = buildDnsResponse(0x2222, "two.com", DnsParser.TYPE_A, answerTtls = listOf(60))
        val resp3 = buildDnsResponse(0x3333, "three.com", DnsParser.TYPE_A, answerTtls = listOf(60))

        cache.put("example.com:1", resp1, 60)
        cache.put("two.com:1", resp2, 60)

        // Touch example.com so two.com becomes least recently used
        val hit1 = cache.getWithTransactionId("example.com:1", 0x99.toByte(), 0x88.toByte())
        assertNotNull(hit1)
        assertEquals(0x99.toByte(), hit1!![0])
        assertEquals(0x88.toByte(), hit1[1])

        // Insert third -> evicts two.com
        cache.put("three.com:1", resp3, 60)
        assertNull(cache.getWithTransactionId("two.com:1", 0x00, 0x01))
        assertNotNull(cache.getWithTransactionId("example.com:1", 0x00, 0x02))

        // Advance past TTL -> expires
        nowMs += 61_000L
        assertNull(cache.getWithTransactionId("example.com:1", 0x00, 0x03))
    }

    @Test
    fun ruleMatcher_blocksAdsAndProtectsSafeSuffixes() {
        val matcher = RuleMatcher()
        val rules = """
            # Comment line
            doubleclick.net
            ads.tracker.io
            aax.amazon.com
            banner.jio.com
        """.trimIndent()
        matcher.loadRulesFromStream(ByteArrayInputStream(rules.toByteArray(StandardCharsets.UTF_8)))

        assertEquals(4, matcher.ruleCount())
        assertTrue(matcher.isBlocked("doubleclick.net"))
        assertTrue(matcher.isBlocked("AD.DOUBLECLICK.NET."))
        assertTrue(matcher.isBlocked("sub.ads.tracker.io"))
        assertFalse(matcher.isBlocked("example.com"))

        // Critical safety domains & suffix roots must override blocklist entries
        assertFalse(matcher.isBlocked("aax.amazon.com"))
        assertFalse(matcher.isBlocked("banner.jio.com"))
        assertFalse(matcher.isBlocked("ims.mnc001.mcc404.3gppnetwork.org"))
        assertFalse(matcher.isBlocked("google.com"))
    }
}
