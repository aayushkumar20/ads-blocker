package com.adblocker.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.provider.Telephony
import android.util.Log
import androidx.core.app.NotificationCompat
import com.adblocker.app.MainActivity
import com.adblocker.app.engine.DnsCache
import com.adblocker.app.engine.DnsParser
import com.adblocker.app.engine.RuleMatcher
import com.adblocker.app.model.VpnState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * On-Device VpnService that captures ONLY local DNS requests and blocks ad networks.
 * Banking apps, Google Messages, SMS/MMS, and Carrier RCS bypass the VPN completely.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AdBlockerVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var workerJob: Job? = null

    private val serviceJob = SupervisorJob()
    private val serviceScope = CoroutineScope(Dispatchers.IO + serviceJob)
    private val dnsDispatcher = Dispatchers.IO.limitedParallelism(MAX_DNS_THREADS)
    private val upstreamSemaphore = Semaphore(MAX_CONCURRENT_UPSTREAM)

    private val dnsCache = DnsCache(maxEntries = 1024)
    private val inFlightQueries = ConcurrentHashMap<String, CompletableDeferred<ByteArray?>>()

    private val stateLock = Any()
    private val writeLock = Any()

    @Volatile
    private var isRunning = false

    @Volatile
    private var startGeneration = 0L

    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    // Critical Messaging, SMS, RCS, Carrier Services, and Push notification packages that MUST NEVER pass through VPN
    private val knownMessagingAndTelephonyPackages = setOf(
        // Google Messages, Carrier RCS & Push notifications
        "com.google.android.apps.messaging",        // Google Messages (Default RCS/SMS app)
        "com.google.android.ims",                   // Carrier Services (RCS engine & Carrier Provisioning)
        "com.google.android.gms",                   // Google Play Services (SMS Retriever API, 2FA prompts, FCM push)
        "com.google.android.gsf",                   // Google Services Framework
        "com.google.android.apps.carrier.carrierwifi", // Carrier Wi-Fi Calling & SMS
        "com.google.android.partnersetup",          // Partner telephony setup

        // Samsung Telephony & Messaging
        "com.samsung.android.messaging",            // Samsung Messages
        "com.sec.android.app.samsungapps",          // Samsung App store/services
        "com.sec.imsservice",                       // Samsung IMS (VoLTE / VoWiFi / RCS)
        "com.samsung.ims.smk",                      // Samsung IMS framework

        // Core Android Telephony, SMS & System Messaging
        "com.android.phone",                        // Phone & Telephony framework
        "com.android.server.telecom",               // Telecom framework
        "com.android.providers.telephony",          // Telephony Provider / SMS storage
        "com.android.mms",                          // AOSP / OEM MMS & SMS app
        "com.android.mms.service",                  // MMS System Service
        "com.android.messaging",                    // Android Messaging app
        "com.android.incallui",                     // In-call UI
        "com.android.stk",                          // SIM Toolkit (Operator flash SMS / Bank OTP)
        "com.android.stk2",                         // SIM Toolkit 2
        "com.android.cellbroadcastreceiver",        // Emergency / critical government alerts
        "com.google.android.cellbroadcastreceiver", // Google Emergency text alerts

        // Hardware / SoC Carrier & IMS Engines
        "com.qualcomm.qti.uceShimService",          // Qualcomm User Capability Exchange (RCS)
        "com.qualcomm.qti.telephonyservice",        // Qualcomm Telephony Service
        "com.mediatek.telephony",                   // MediaTek Telephony
        "com.mediatek.ims",                         // MediaTek IMS

        // OEM Custom SMS / Messaging
        "com.oneplus.mms",                          // OnePlus Messages
        "com.coloros.mms",                          // Oppo Messages
        "com.heytap.mms",                           // Realme / HeyTap Messages
        "com.oppo.mms",                             // Oppo Messages
        "com.vivo.mms",                             // Vivo Messages
        "com.bbk.mms",                              // BBK / Vivo Messages
        "com.motorola.messaging",                   // Motorola Messages
        "com.asus.message",                         // Asus Messages
        "com.huawei.message",                       // Huawei Messages

        // Popular Alternative SMS & OTP Delivery Apps
        "com.microsoft.android.smsorganizer",       // Microsoft SMS Organizer
        "com.truecaller",                           // Truecaller SMS / Caller ID
        "com.whatsapp",                             // WhatsApp (Business OTPs)
        "com.whatsapp.w4b",                         // WhatsApp Business
        "org.telegram.messenger",                   // Telegram
        "org.thoughtcrime.securesms"                // Signal
    )

    private val messagingKeywords = listOf(
        "message", "messaging", "sms", "mms", "rcs", "carrier",
        "telephony", "telecom", "ims", "cellbroadcast"
    )

    // Essential Carrier, Telecom Account & Shopping/Payment app packages that must connect natively
    private val knownShoppingAndCarrierPackages = setOf(
        // Reliance Jio Services & Telephony Account
        "com.jio.myjio",                            // MyJio (Account balance, recharge, carrier authentication)
        "com.ril.jio.myjio",                        // MyJio alternate package
        "com.jio.media.jiobeats",                   // JioSaavn
        "com.jio.jioplay.tv",                       // JioCinema
        "com.jio.media.ondemand",                   // JioCinema
        "com.jiochat.jiochatapp",                   // JioChat
        "com.jio.join",                             // JioJoin / Jio4GVoice
        "com.jio.smarttelecom",                     // Jio Telecom
        "com.ril.jio.uis",                          // Jio Carrier Services
        "com.jio.jiocare",                          // JioCare

        // Amazon Shopping, Pay & Services
        "in.amazon.mShop.android.shopping",         // Amazon India (Shopping & Amazon Pay UPI)
        "com.amazon.mShop.android.shopping",        // Amazon Global Shopping
        "com.amazon.avod.thirdpartyclient",         // Prime Video
        "com.amazon.mp3",                           // Amazon Music
        "com.amazon.kindle",                        // Kindle
        "com.amazon.dee.app"                        // Alexa
    )

    private val shoppingAndCarrierKeywords = listOf(
        "amazon", "myjio", "jio"
    )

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

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        startForeground(
            NOTIFICATION_ID,
            createNotification("Ads Blocker Active", "Filtering 77,000+ ad & tracker networks")
        )

        val generation = synchronized(stateLock) {
            if (isRunning || vpnInterface != null) return START_STICKY
            ++startGeneration
        }

        serviceScope.launch {
            startVpnAsync(generation)
        }

        return START_STICKY
    }

    private fun startVpnAsync(generation: Long) {
        if (generation != startGeneration) return

        // Load rules off the main thread before accepting packets
        RuleMatcher.instance.loadRules(this)
        if (generation != startGeneration) return

        try {
            val builder = Builder()
                .setSession("Ads Blocker")
                .setMtu(1500)
                .addAddress("10.233.0.1", 32)
                .addDnsServer("10.233.0.2")
                // Route ONLY the virtual DNS server IP so normal traffic & banking bypass VPN
                .addRoute("10.233.0.2", 32)

            val pm = packageManager
            val disallowedPackages = collectBypassPackages(pm)

            var excludedCount = 0
            for (pkg in disallowedPackages) {
                if (pkg != packageName) {
                    try {
                        builder.addDisallowedApplication(pkg)
                        excludedCount++
                    } catch (_: Exception) {
                        // Safe to ignore if uninstalled between query and establish
                    }
                }
            }
            Log.i(TAG, "Guaranteed messaging and banking safety: bypassed $excludedCount critical packages.")

            if (generation != startGeneration) return

            val established = builder.establish() ?: run {
                Log.e(TAG, "VpnService.Builder.establish() returned null")
                stopVpn()
                return
            }

            synchronized(stateLock) {
                if (generation != startGeneration) {
                    try {
                        established.close()
                    } catch (_: Exception) {
                    }
                    return
                }
                vpnInterface = established
                isRunning = true
            }

            registerNetworkCallback()
            VpnState.setActive(true)
            startPacketProcessing(established)
            Log.d(TAG, "VPN tunnel successfully established.")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to establish VPN tunnel", e)
            stopVpn()
        }
    }

    private fun collectBypassPackages(pm: PackageManager): Set<String> {
        val disallowedPackages = HashSet<String>(128)
        val installedPackageNames = HashSet<String>(256)

        // 1. Detect device's default SMS app dynamically
        try {
            Telephony.Sms.getDefaultSmsPackage(this)?.let { disallowedPackages.add(it) }
        } catch (e: Exception) {
            Log.w(TAG, "Could not query default SMS package", e)
        }

        // 2. Detect apps registered to handle SMS/MMS intents
        try {
            val smstoIntent = Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:"))
            val smsHandlers = pm.queryIntentActivities(smstoIntent, 0)
            for (info in smsHandlers) {
                info.activityInfo?.packageName?.let { disallowedPackages.add(it) }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Could not query SMS intent handlers", e)
        }

        // 3. Scan installed apps without GET_META_DATA to avoid heavy binder IPC payloads
        val installedApps = pm.getInstalledApplications(0)
        for (app in installedApps) {
            installedPackageNames.add(app.packageName)
            val pkgName = app.packageName.lowercase(Locale.ROOT)

            var matched = knownMessagingAndTelephonyPackages.contains(pkgName) ||
                knownBankingPackages.contains(pkgName) ||
                knownShoppingAndCarrierPackages.contains(pkgName) ||
                messagingKeywords.any { pkgName.contains(it) } ||
                bankingKeywords.any { pkgName.contains(it) } ||
                shoppingAndCarrierKeywords.any { pkgName.contains(it) }

            if (!matched) {
                val appLabel = try {
                    pm.getApplicationLabel(app).toString().lowercase(Locale.ROOT)
                } catch (_: Exception) {
                    ""
                }
                if (appLabel.isNotEmpty()) {
                    matched = messagingKeywords.any { appLabel.contains(it) } ||
                        bankingKeywords.any { appLabel.contains(it) } ||
                        shoppingAndCarrierKeywords.any { appLabel.contains(it) }
                }
            }

            if (matched) {
                disallowedPackages.add(app.packageName)
            }
        }

        // 4. Include known critical packages only if actually installed (avoids NameNotFoundException storms)
        for (pkg in knownMessagingAndTelephonyPackages) {
            if (installedPackageNames.contains(pkg)) disallowedPackages.add(pkg)
        }
        for (pkg in knownShoppingAndCarrierPackages) {
            if (installedPackageNames.contains(pkg)) disallowedPackages.add(pkg)
        }

        return disallowedPackages
    }

    private fun startPacketProcessing(pfd: ParcelFileDescriptor) {
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)

        workerJob = serviceScope.launch {
            val buffer = ByteArray(32768)
            try {
                while (isActive && isRunning) {
                    val length = try {
                        inputStream.read(buffer)
                    } catch (e: Exception) {
                        if (isRunning && isActive) {
                            Log.e(TAG, "Error in packet processing loop", e)
                        }
                        break
                    }

                    if (length < 0) {
                        // EOF: TUN descriptor closed or revoked
                        break
                    }
                    if (length == 0) {
                        // Prevent 100% CPU spin if underlying descriptor yields 0
                        delay(10)
                        continue
                    }

                    processPacket(buffer, length, outputStream)
                }
            } finally {
                if (isRunning) {
                    stopVpn()
                }
            }
        }
    }

    private fun processPacket(packet: ByteArray, length: Int, outStream: FileOutputStream) {
        if (length < 28) return

        val version = (packet[0].toInt() shr 4) and 0x0F
        if (version != 4) return

        val headerLen = (packet[0].toInt() and 0x0F) * 4
        if (headerLen < 20 || length < headerLen + 8) return

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return // UDP only

        val dstPort = ((packet[headerLen + 2].toInt() and 0xFF) shl 8) or
            (packet[headerLen + 3].toInt() and 0xFF)
        if (dstPort != 53) return

        val dnsOffset = headerLen + 8
        val dnsLength = length - dnsOffset
        if (dnsLength < 12) return

        val parsed = DnsParser.extractDomainName(packet, dnsOffset, dnsLength) ?: return
        val domain = parsed.first
        val qType = parsed.second

        if (RuleMatcher.instance.isBlocked(domain)) {
            VpnState.incrementBlocked(domain)
            val blockedDns = DnsParser.buildBlockedResponse(packet, dnsOffset, dnsLength, qType)
            if (blockedDns.isNotEmpty()) {
                writeUdpIpResponse(packet, headerLen, blockedDns, outStream)
            }
            return
        }

        val cacheKey = "${domain.lowercase(Locale.ROOT)}:$qType"
        val cachedDns = dnsCache.getWithTransactionId(
            cacheKey,
            packet[dnsOffset],
            packet[dnsOffset + 1]
        )
        if (cachedDns != null) {
            writeUdpIpResponse(packet, headerLen, cachedDns, outStream)
            return
        }

        // Copy exact bytes before switching coroutines so buffer reuse never corrupts queries
        val origHeaderCopy = packet.copyOf(dnsOffset)
        val dnsQueryCopy = packet.copyOfRange(dnsOffset, length)

        serviceScope.launch(dnsDispatcher) {
            val upstreamResponse = resolveWithCoalescing(cacheKey, dnsQueryCopy)
            if (upstreamResponse != null && isRunning) {
                writeUdpIpResponse(origHeaderCopy, headerLen, upstreamResponse, outStream)
            }
        }
    }

    private suspend fun resolveWithCoalescing(cacheKey: String, dnsQuery: ByteArray): ByteArray? {
        while (isRunning) {
            val existing = inFlightQueries[cacheKey]
            if (existing != null) {
                val shared = existing.await() ?: return null
                if (shared.size < 2) return null
                val copy = shared.copyOf()
                copy[0] = dnsQuery[0]
                copy[1] = dnsQuery[1]
                return copy
            }

            val deferred = CompletableDeferred<ByteArray?>()
            if (inFlightQueries.putIfAbsent(cacheKey, deferred) == null) {
                var result: ByteArray? = null
                try {
                    result = upstreamSemaphore.withPermit {
                        if (!isRunning) null else forwardToUpstreamDns(dnsQuery)
                    }
                    if (result != null) {
                        val ttlSeconds = DnsParser.extractCacheTtlSeconds(result, result.size)
                        if (ttlSeconds > 0) {
                            dnsCache.put(cacheKey, result, ttlSeconds)
                        }
                    }
                } finally {
                    deferred.complete(result)
                    inFlightQueries.remove(cacheKey, deferred)
                }
                return result
            }
        }
        return null
    }

    private fun forwardToUpstreamDns(queryBytes: ByteArray): ByteArray? {
        for (serverAddr in UPSTREAM_SERVERS) {
            if (!isRunning) return null
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                protect(socket)
                socket.soTimeout = UPSTREAM_TIMEOUT_MS

                val sendPacket = DatagramPacket(queryBytes, 0, queryBytes.size, serverAddr, 53)
                socket.send(sendPacket)

                val buf = ByteArray(2048)
                val recvPacket = DatagramPacket(buf, buf.size)
                socket.receive(recvPacket)

                if (recvPacket.length >= 12) {
                    val result = ByteArray(recvPacket.length)
                    System.arraycopy(recvPacket.data, 0, result, 0, recvPacket.length)
                    return result
                }
            } catch (_: Exception) {
                // Try fallback upstream DNS
            } finally {
                socket?.close()
            }
        }
        return null
    }

    private fun writeUdpIpResponse(
        origIpPacket: ByteArray,
        origHeaderLen: Int,
        dnsPayload: ByteArray,
        outStream: FileOutputStream
    ) {
        if (!isRunning || origIpPacket.size < origHeaderLen + 4) return

        val ipPacket = buildUdpIpResponse(origIpPacket, origHeaderLen, dnsPayload)
        synchronized(writeLock) {
            if (!isRunning) return
            try {
                outStream.write(ipPacket)
            } catch (e: Exception) {
                if (isRunning) {
                    Log.w(TAG, "Failed writing response to TUN", e)
                }
            }
        }
    }

    private fun buildUdpIpResponse(
        origIpPacket: ByteArray,
        origHeaderLen: Int,
        dnsPayload: ByteArray
    ): ByteArray {
        val totalIpLen = 20 + 8 + dnsPayload.size
        val resp = ByteArray(totalIpLen)

        // IPv4 Header (20 bytes)
        resp[0] = 0x45.toByte()
        resp[1] = 0x00.toByte()
        resp[2] = ((totalIpLen shr 8) and 0xFF).toByte()
        resp[3] = (totalIpLen and 0xFF).toByte()
        resp[4] = 0x00.toByte()
        resp[5] = 0x00.toByte()
        resp[6] = 0x40.toByte()
        resp[7] = 0x00.toByte()
        resp[8] = 64.toByte()
        resp[9] = 17.toByte() // UDP

        // Swap Source & Dest IP addresses
        System.arraycopy(origIpPacket, 16, resp, 12, 4)
        System.arraycopy(origIpPacket, 12, resp, 16, 4)

        val ipChecksum = computeChecksum(resp, 0, 20)
        resp[10] = ((ipChecksum shr 8) and 0xFF).toByte()
        resp[11] = (ipChecksum and 0xFF).toByte()

        // Swap UDP ports using actual incoming IP header length
        resp[20] = origIpPacket[origHeaderLen + 2]
        resp[21] = origIpPacket[origHeaderLen + 3]
        resp[22] = origIpPacket[origHeaderLen]
        resp[23] = origIpPacket[origHeaderLen + 1]

        val udpLen = 8 + dnsPayload.size
        resp[24] = ((udpLen shr 8) and 0xFF).toByte()
        resp[25] = (udpLen and 0xFF).toByte()
        resp[26] = 0x00
        resp[27] = 0x00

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

    private fun registerNetworkCallback() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            connectivityManager = cm
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onLost(network: Network) {
                    dnsCache.clear()
                }
            }
            networkCallback = callback
            cm.registerDefaultNetworkCallback(callback)
        } catch (e: Exception) {
            Log.w(TAG, "Unable to register default network callback", e)
        }
    }

    private fun unregisterNetworkCallback() {
        val cm = connectivityManager ?: return
        val cb = networkCallback ?: return
        try {
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        } finally {
            networkCallback = null
            connectivityManager = null
        }
    }

    private fun stopVpn() {
        val pfdToClose: ParcelFileDescriptor?
        synchronized(stateLock) {
            startGeneration++
            isRunning = false
            pfdToClose = vpnInterface
            vpnInterface = null
        }

        unregisterNetworkCallback()

        workerJob?.cancel()
        workerJob = null

        try {
            pfdToClose?.close()
        } catch (e: Exception) {
            Log.e(TAG, "Error closing VPN descriptor", e)
        }

        for ((key, deferred) in inFlightQueries) {
            deferred.complete(null)
            inFlightQueries.remove(key, deferred)
        }
        dnsCache.clear()

        VpnState.setActive(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        Log.d(TAG, "VPN tunnel stopped.")
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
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
        private const val MAX_DNS_THREADS = 8
        private const val MAX_CONCURRENT_UPSTREAM = 16
        private const val UPSTREAM_TIMEOUT_MS = 1200

        private val UPSTREAM_SERVERS = arrayOf(
            InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1)),
            InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
        )
    }
}
