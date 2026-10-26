package com.adblocker.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.adblocker.app.MainActivity
import com.adblocker.app.engine.DnsParser
import com.adblocker.app.engine.RuleMatcher
import com.adblocker.app.model.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * On-Device VpnService that captures ONLY local DNS requests and blocks ad networks.
 * Banking apps and normal web traffic remain completely direct and unaltered.
 */
class AdBlockerVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var workerJob: Job? = null
    private val serviceScope = CoroutineScope(Dispatchers.IO)

    // Comprehensive list of known global and regional banking/payment app packages
    private val knownBankingPackages = setOf(
        "com.google.android.apps.nbu.paisa.user", // Google Pay
        "net.one97.paytm",                        // Paytm
        "com.phonepe.app",                        // PhonePe
        "in.org.npci.upiapp",                     // BHIM UPI
        "com.chase.sig.android",                  // Chase
        "com.infonow.bofa",                       // Bank of America
        "com.wf.wellsfargomobile",                // Wells Fargo
        "com.citi.citimobile",                    // Citi
        "com.capitalone.mobile",                  // Capital One
        "com.americanexpress.android.acctsvcs.us",// Amex
        "com.discoverfinancial.mobile",           // Discover
        "com.paypal.android.p2pmobile",           // PayPal
        "com.venmo",                              // Venmo
        "com.squareup.cash",                      // Cash App
        "com.revolut.revolut",                    // Revolut
        "co.uk.monzo",                            // Monzo
        "com.n26.android",                        // N26
        "com.transferwise.android",               // Wise
        "com.barclays.android.barclaysmobilebanking", // Barclays
        "com.rbs.mobile.android.natwest",         // NatWest
        "com.grppgb.plsp",                        // Santander
        "com.sbi.lotusintouch",                   // YONO SBI
        "com.snapwork.hdfc",                      // HDFC Bank
        "com.csam.icici.bank.imobile",            // iMobile ICICI
        "com.axis.mobile",                        // Axis Bank
        "com.msf.kbank.mobile",                   // Kotak Mobile
        "com.infrasofttech.indianbank",           // Indian Bank
        "com.canarabank.mobility",                // Canara Bank
        "com.bob.mobilebanking",                  // Bank of Baroda
        "com.dreamplug.androidapp",               // CRED
        "indwin.c3.shareapp",                     // Slice
        "com.zerodha.kite3",                      // Zerodha Kite
        "com.nextbillion.groww",                  // Groww
        "com.upstox.pro"                          // Upstox
    )

    private val bankingKeywords = listOf(
        "bank", "pay", "upi", "wallet", "credit", "card", "finance",
        "money", "loan", "invest", "trading", "crypto", "wealth"
    )

    override fun onCreate() {
        super.onCreate()
        RuleMatcher.instance.loadRules(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        startForeground(NOTIFICATION_ID, createNotification("Ads Blocker Active", "Filtering 77,000+ ad & tracker networks"))
        startVpn()

        return START_STICKY
    }

    private fun startVpn() {
        if (vpnInterface != null) return

        try {
            val builder = Builder()
                .setSession("Ads Blocker")
                .setMtu(1500)
                // Virtual TUN address
                .addAddress("10.233.0.1", 32)
                // Local virtual DNS address
                .addDnsServer("10.233.0.2")
                // Route ONLY the DNS server IP (NOT 0.0.0.0/0).
                // This ensures all normal web traffic & banking HTTPS calls bypass the VPN!
                .addRoute("10.233.0.2", 32)

            // DYNAMIC BANKING APP AUTO-DETECTION:
            // Scans all installed apps and auto-excludes any banking, financial, or UPI app
            val pm = packageManager
            val installedApps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            val excludedCount = java.util.concurrent.atomic.AtomicInteger(0)

            for (app in installedApps) {
                val pkgName = app.packageName.lowercase()
                val appLabel = try { pm.getApplicationLabel(app).toString().lowercase() } catch (_: Exception) { "" }

                val isBankingApp = knownBankingPackages.contains(pkgName) ||
                        bankingKeywords.any { keyword -> pkgName.contains(keyword) || appLabel.contains(keyword) }

                if (isBankingApp && pkgName != packageName) {
                    try {
                        builder.addDisallowedApplication(app.packageName)
                        excludedCount.incrementAndGet()
                        Log.d(TAG, "Auto-bypassed banking/finance app: ${app.packageName}")
                    } catch (e: Exception) {
                        Log.w(TAG, "Could not exclude package: ${app.packageName}", e)
                    }
                }
            }
            Log.i(TAG, "Guaranteed banking safety: dynamically excluded ${excludedCount.get()} banking apps.")

            vpnInterface = builder.establish()
            VpnState.setActive(true)
            startPacketProcessing()
            Log.d(TAG, "VPN tunnel successfully established.")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to establish VPN tunnel", e)
            stopVpn()
        }
    }

    private fun startPacketProcessing() {
        val pfd = vpnInterface ?: return
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)

        workerJob = serviceScope.launch {
            val buffer = ByteArray(32767)

            while (isActive) {
                try {
                    val length = inputStream.read(buffer)
                    if (length > 0) {
                        processPacket(buffer, length, outputStream)
                    }
                } catch (e: Exception) {
                    if (isActive) {
                        Log.e(TAG, "Error in packet processing loop", e)
                    }
                    break
                }
            }
        }
    }

    private fun processPacket(packet: ByteArray, length: Int, outStream: FileOutputStream) {
        // Basic IPv4 header verification
        val version = (packet[0].toInt() shr 4) and 0x0F
        if (version != 4) return // Only IPv4 handled

        val headerLen = (packet[0].toInt() and 0x0F) * 4
        val protocol = packet[9].toInt() and 0xFF

        // We only intercept UDP (protocol 17) on port 53 (DNS)
        if (protocol != 17 || length < headerLen + 8) return

        val srcPort = ((packet[headerLen].toInt() and 0xFF) shl 8) or (packet[headerLen + 1].toInt() and 0xFF)
        val dstPort = ((packet[headerLen + 2].toInt() and 0xFF) shl 8) or (packet[headerLen + 3].toInt() and 0xFF)

        if (dstPort != 53) return // Not DNS query

        val udpHeaderLen = 8
        val dnsOffset = headerLen + udpHeaderLen
        val dnsLength = length - dnsOffset

        if (dnsLength < 12) return

        val parsed = DnsParser.extractDomainName(packet, dnsOffset, dnsLength) ?: return
        val domain = parsed.first

        if (RuleMatcher.instance.isBlocked(domain)) {
            Log.i(TAG, "BLOCKED: $domain")
            VpnState.incrementBlocked(domain)

            val blockedDnsResponse = DnsParser.buildBlockedResponse(packet, dnsOffset, dnsLength)
            val ipPacket = buildUdpIpResponse(packet, blockedDnsResponse)
            synchronized(outStream) {
                outStream.write(ipPacket)
            }
        } else {
            // Legitimate domain (e.g. news, safe web, streaming)
            serviceScope.launch {
                val upstreamResponse = forwardToUpstreamDns(packet, dnsOffset, dnsLength)
                if (upstreamResponse != null) {
                    val ipPacket = buildUdpIpResponse(packet, upstreamResponse)
                    synchronized(outStream) {
                        try {
                            outStream.write(ipPacket)
                        } catch (e: Exception) {
                            Log.e(TAG, "Failed writing upstream response to TUN", e)
                        }
                    }
                }
            }
        }
    }

    private fun forwardToUpstreamDns(queryPacket: ByteArray, offset: Int, length: Int): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protect(socket) // CRITICAL: Prevent looping back through VPN interface
            socket.soTimeout = 2500

            val serverAddr = InetAddress.getByName("1.1.1.1")
            val sendPacket = DatagramPacket(queryPacket, offset, length, serverAddr, 53)
            socket.send(sendPacket)

            val buf = ByteArray(1500)
            val recvPacket = DatagramPacket(buf, buf.size)
            socket.receive(recvPacket)

            val result = ByteArray(recvPacket.length)
            System.arraycopy(recvPacket.data, 0, result, 0, recvPacket.length)
            result
        } catch (e: Exception) {
            null
        } finally {
            socket?.close()
        }
    }

    private fun buildUdpIpResponse(origIpPacket: ByteArray, dnsPayload: ByteArray): ByteArray {
        val totalIpLen = 20 + 8 + dnsPayload.size
        val resp = ByteArray(totalIpLen)

        // IPv4 Header (20 bytes)
        resp[0] = 0x45.toByte() // Version 4, Header length 5 (20 bytes)
        resp[1] = 0x00.toByte() // TOS
        resp[2] = ((totalIpLen shr 8) and 0xFF).toByte()
        resp[3] = (totalIpLen and 0xFF).toByte()
        resp[4] = 0x00.toByte() // Identification
        resp[5] = 0x00.toByte()
        resp[6] = 0x40.toByte() // Flags: Don't Fragment
        resp[7] = 0x00.toByte()
        resp[8] = 64.toByte()   // TTL
        resp[9] = 17.toByte()   // Protocol: UDP

        // Swap Source & Dest IP addresses
        // Original Dest IP becomes Source IP
        System.arraycopy(origIpPacket, 16, resp, 12, 4)
        // Original Source IP becomes Dest IP
        System.arraycopy(origIpPacket, 12, resp, 16, 4)

        // IP Checksum
        val ipChecksum = computeChecksum(resp, 0, 20)
        resp[10] = ((ipChecksum shr 8) and 0xFF).toByte()
        resp[11] = (ipChecksum and 0xFF).toByte()

        // UDP Header (8 bytes)
        // Original Dest Port becomes Source Port
        resp[20] = origIpPacket[22]
        resp[21] = origIpPacket[23]
        // Original Source Port becomes Dest Port
        resp[22] = origIpPacket[20]
        resp[23] = origIpPacket[21]

        val udpLen = 8 + dnsPayload.size
        resp[24] = ((udpLen shr 8) and 0xFF).toByte()
        resp[25] = (udpLen and 0xFF).toByte()
        resp[26] = 0x00 // UDP Checksum (0 = disabled in IPv4 UDP)
        resp[27] = 0x00

        // DNS Payload
        System.arraycopy(dnsPayload, 0, resp, 28, dnsPayload.size)

        return resp
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length) {
            val high = data[i].toInt() and 0xFF
            val low = if (i + 1 < offset + length) data[i + 1].toInt() and 0xFF else 0
            sum += (high shl 8) or low
            i += 2
        }
        while (sum shr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv()) and 0xFFFF
    }

    private fun stopVpn() {
        workerJob?.cancel()
        workerJob = null

        try {
            vpnInterface?.close()
        } catch (e: Exception) {
            Log.e(TAG, "Error closing VPN descriptor", e)
        }
        vpnInterface = null

        VpnState.setActive(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        Log.d(TAG, "VPN tunnel stopped.")
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun createNotification(title: String, text: String): Notification {
        val channelId = "ads_blocker_vpn_channel"
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                "Ads Blocker Protection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows active ad-blocking status in background"
            }
            notificationManager.createNotificationChannel(channel)
        }

        val openAppIntent = Intent(this, MainActivity::class.java)
        val pOpenIntent = PendingIntent.getActivity(
            this, 0, openAppIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val stopIntent = Intent(this, AdBlockerVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val pStopIntent = PendingIntent.getService(
            this, 1, stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, channelId)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(pOpenIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Deactivate", pStopIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val TAG = "AdBlockerVpnService"
        const val ACTION_STOP = "com.adblocker.app.ACTION_STOP"
        private const val NOTIFICATION_ID = 1001
    }
}
