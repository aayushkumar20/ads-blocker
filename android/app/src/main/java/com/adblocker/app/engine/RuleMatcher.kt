package com.adblocker.app.engine

import android.content.Context
import android.util.Log
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.util.Locale

/**
 * High-performance on-device domain matcher.
 * Operates 100% locally with zero external network calls or cloud servers.
 */
class RuleMatcher internal constructor() {

    @Volatile
    private var blockedDomains: Set<String> = emptySet()

    @Volatile
    private var isLoaded = false
    private val loadLock = Any()

    // Critical communication, OTP, RCS, and Telephony domains that MUST NEVER be blocked (exact match)
    private val criticalCommunicationDomains = hashSetOf(
        "smartlock.google.com",
        "messages.google.com",
        "jibe.google.com",
        "rcs.telephony.goog",
        "telephony.goog",
        "mtalk.google.com",
        "fcm.googleapis.com",
        "android.clients.google.com",
        "identitytoolkit.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "firebaselogging.googleapis.com",
        "firebaselogging-pa.googleapis.com",
        "carrierconfig.googleapis.com",
        "accounts.google.com",
        "play.googleapis.com",
        "firebaseio.com",
        "firebaseapp.com",
        "twilio.com",
        "sinch.com",
        "infobip.com",
        "gupshup.io",
        "msg91.com",
        "karix.com",
        "karix.solutions",
        "textlocal.in",
        "fast2sms.com",
        "route-mobile.com",
        // Amazon bootstrapping, retail direct, and telemetry services
        "aan.amazon.com",
        "aax-eu-dub.amazon.com",
        "aax-us-east-retail-direct.amazon.com",
        "device-metrics-us.amazon.com",
        "device-metrics-us-2.amazon.com",
        "uedata.amazon.com",
        "fls-na.amazon.com",
        "fls-na.amazon-adsystem.com",
        "fls-eu.amazon-adsystem.com",
        "fls-fe.amazon-adsystem.com",
        "rcm-images.amazon.com",
        "rcm.amazon.com",
        // Jio carrier, app banners, and account services
        "jioads.akamaized.net"
    )

    // Suffix roots (exact + all subdomains) that MUST NEVER be blocked
    private val safeSuffixRoots = hashSetOf(
        "3gppnetwork.org",     // Global carrier IMS, VoLTE, VoWiFi, RCS, SMS over IP core network
        "telephony.goog",      // Google RCS backbone
        "jibe.google.com",     // Google Jibe RCS servers
        "jibe.cloud",          // Google Jibe Cloud
        "msg91.com",           // OTP gateway
        "twilio.com",          // SMS/OTP gateway
        "sinch.com",           // Carrier messaging & OTP
        "infobip.com",         // Banking SMS/OTP
        "gupshup.io",          // Messaging/OTP gateway
        "karix.com",           // Banking OTP gateway
        "karix.solutions",
        // Jio carrier & entertainment domains
        "jio.com",
        "ril.com",
        "jiocinema.com",
        "jiosaavn.com",
        // Amazon shopping, payments & asset CDN domains
        "amazon.com",
        "amazon.in",
        "media-amazon.com",
        "images-amazon.com",
        "ssl-images-amazon.com",
        "a2z.com"
    )

    // Explicit whitelist for banking, payment, and critical services (exact match)
    private val guaranteedSafeDomains = hashSetOf(
        "google.com",
        "gstatic.com",
        "googleapis.com",
        "googlevideo.com",
        "youtube.com",
        "apple.com",
        "icloud.com",
        "chase.com",
        "bankofamerica.com",
        "wellsfargo.com",
        "citi.com",
        "paypal.com",
        "hdfcbank.com",
        "icicibank.com",
        "sbi.co.in",
        "npci.org.in",
        "phonepe.com",
        "paytm.com",
        "revolut.com",
        "monzo.com",
        "wise.com",
        "amazon.com",
        "amazon.in",
        "media-amazon.com",
        "images-amazon.com",
        "ssl-images-amazon.com",
        "a2z.com",
        "jio.com",
        "ril.com",
        "jiocinema.com",
        "jiosaavn.com"
    )

    private val exactSafeDomains: HashSet<String> = HashSet<String>(
        criticalCommunicationDomains.size + guaranteedSafeDomains.size
    ).apply {
        addAll(criticalCommunicationDomains)
        addAll(guaranteedSafeDomains)
    }

    fun loadRules(context: Context) {
        if (isLoaded) return
        synchronized(loadLock) {
            if (isLoaded) return
            try {
                context.assets.open("blocklist.txt").use { inputStream ->
                    loadRulesFromStream(inputStream)
                }
                Log.d(TAG, "Loaded ${blockedDomains.size} blocklist rules into memory.")
            } catch (e: Exception) {
                Log.e(TAG, "Error loading blocklist rules", e)
            }
        }
    }

    internal fun loadRulesFromStream(inputStream: InputStream) {
        val loadedSet = HashSet<String>(85_000)
        BufferedReader(InputStreamReader(inputStream)).useLines { lines ->
            lines.forEach { line ->
                val trimmed = line.trim().lowercase(Locale.ROOT)
                if (trimmed.isNotEmpty() && !trimmed.startsWith("#")) {
                    loadedSet.add(trimmed)
                }
            }
        }
        blockedDomains = loadedSet
        isLoaded = true
    }

    /**
     * Checks if a domain is an ad/tracker domain.
     * Returns true if blocked, false if legitimate.
     */
    fun isBlocked(domain: String): Boolean {
        val raw = domain.trim()
        if (raw.isEmpty()) return false
        val withoutDot = if (raw.endsWith(".")) raw.substring(0, raw.length - 1) else raw
        if (withoutDot.isEmpty()) return false
        val clean = withoutDot.lowercase(Locale.ROOT)

        // 1. Exact safe domains and critical suffix roots are NEVER blocked
        if (exactSafeDomains.contains(clean) || safeSuffixRoots.contains(clean)) {
            return false
        }

        // 2. Single-pass parent walk: suffix safety overrides blocklist, otherwise check domain/subdomains
        val rules = blockedDomains
        var blocked = rules.contains(clean)
        var dotIndex = clean.indexOf('.')
        while (dotIndex >= 0) {
            val parent = clean.substring(dotIndex + 1)
            if (parent.isEmpty()) break
            if (safeSuffixRoots.contains(parent)) {
                return false
            }
            if (!blocked && rules.contains(parent)) {
                blocked = true
            }
            dotIndex = clean.indexOf('.', dotIndex + 1)
        }

        return blocked
    }

    fun ruleCount(): Int = blockedDomains.size

    companion object {
        private const val TAG = "RuleMatcher"
        val instance by lazy { RuleMatcher() }
    }
}
