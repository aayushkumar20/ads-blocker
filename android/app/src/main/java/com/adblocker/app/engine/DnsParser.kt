package com.adblocker.app.engine

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * Pure on-device DNS UDP packet parser and response synthesizer.
 * Operates without external proxy servers.
 */
object DnsParser {

    private const val UPSTREAM_DNS_PRIMARY = "1.1.1.1"
    private const val UPSTREAM_DNS_SECONDARY = "8.8.8.8"
    private const val DNS_PORT = 53

    /**
     * Extracts the requested domain name from raw DNS packet data.
     */
    fun extractDomainName(data: ByteArray, offset: Int, length: Int): Pair<String, Int>? {
        if (length < 12) return null // DNS header is minimum 12 bytes

        // Check if question count > 0 (bytes 4 and 5)
        val qdCount = ((data[offset + 4].toInt() and 0xFF) shl 8) or (data[offset + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        var pos = offset + 12
        val end = offset + length
        val domain = StringBuilder()

        while (pos < end) {
            val labelLen = data[pos].toInt() and 0xFF
            pos++

            if (labelLen == 0) break // End of domain name
            if ((labelLen and 0xC0) == 0xC0) {
                // Pointer compression (not typical in queries, but handle safely)
                pos++
                break
            }

            if (pos + labelLen > end) return null

            if (domain.isNotEmpty()) domain.append(".")
            for (i in 0 until labelLen) {
                domain.append(data[pos + i].toInt().toChar())
            }
            pos += labelLen
        }

        // Next 4 bytes are QTYPE (2 bytes) and QCLASS (2 bytes)
        val qType = if (pos + 2 <= end) {
            ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        } else 1 // Default A record

        return Pair(domain.toString(), qType)
    }

    /**
     * Builds a DNS response packet returning 0.0.0.0 (A record) to block ad requests immediately.
     */
    fun buildBlockedResponse(queryPacket: ByteArray, offset: Int, length: Int): ByteArray {
        val out = ByteArrayOutputStream()

        // 1. Transaction ID (2 bytes)
        out.write(queryPacket[offset].toInt())
        out.write(queryPacket[offset + 1].toInt())

        // 2. Flags: Standard query response, No error (0x8180)
        out.write(0x81)
        out.write(0x80)

        // 3. QDCOUNT = 1 (1 question)
        out.write(0x00)
        out.write(0x01)

        // 4. ANCOUNT = 1 (1 answer)
        out.write(0x00)
        out.write(0x01)

        // 5. NSCOUNT = 0
        out.write(0x00)
        out.write(0x00)

        // 6. ARCOUNT = 0
        out.write(0x00)
        out.write(0x00)

        // 7. Copy original Question section from query
        var qPos = offset + 12
        val qStart = qPos
        while (qPos < offset + length) {
            val len = queryPacket[qPos].toInt() and 0xFF
            qPos++
            if (len == 0) break
            qPos += len
        }
        qPos += 4 // Include QTYPE and QCLASS
        val qLength = qPos - qStart
        if (qPos <= offset + length) {
            out.write(queryPacket, qStart, qLength)
        }

        // 8. Answer section:
        // Name pointer to original question offset (0xc00c)
        out.write(0xc0)
        out.write(0x0c)

        // Type A = 0x0001
        out.write(0x00)
        out.write(0x01)

        // Class IN = 0x0001
        out.write(0x00)
        out.write(0x01)

        // TTL = 300 seconds (0x0000012c)
        out.write(0x00)
        out.write(0x00)
        out.write(0x01)
        out.write(0x2c)

        // RDLENGTH = 4 bytes (IPv4)
        out.write(0x00)
        out.write(0x04)

        // RDATA = 0.0.0.0 (Sinkhole IP)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)

        return out.toByteArray()
    }

    /**
     * Forwards an allowed DNS query to upstream public DNS (Cloudflare 1.1.1.1) and returns response.
     */
    fun forwardQuery(queryPacket: ByteArray, offset: Int, length: Int): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            socket.soTimeout = 2500

            val serverAddr = InetAddress.getByName(UPSTREAM_DNS_PRIMARY)
            val sendPacket = DatagramPacket(queryPacket, offset, length, serverAddr, DNS_PORT)
            socket.send(sendPacket)

            val buffer = ByteArray(1500)
            val receivePacket = DatagramPacket(buffer, buffer.size)
            socket.receive(receivePacket)

            val result = ByteArray(receivePacket.length)
            System.arraycopy(receivePacket.data, 0, result, 0, receivePacket.length)
            result
        } catch (e: Exception) {
            // Secondary fallback
            try {
                val serverAddr2 = InetAddress.getByName(UPSTREAM_DNS_SECONDARY)
                val sendPacket = DatagramPacket(queryPacket, offset, length, serverAddr2, DNS_PORT)
                socket?.send(sendPacket)

                val buffer = ByteArray(1500)
                val receivePacket = DatagramPacket(buffer, buffer.size)
                socket?.receive(receivePacket)

                val result = ByteArray(receivePacket.length)
                System.arraycopy(receivePacket.data, 0, result, 0, receivePacket.length)
                result
            } catch (e2: Exception) {
                null
            }
        } finally {
            socket?.close()
        }
    }
}
