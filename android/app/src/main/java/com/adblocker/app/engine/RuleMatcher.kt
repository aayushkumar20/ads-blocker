package com.adblocker.app.engine

import android.content.Context
import android.util.Log
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.ConcurrentHashMap

/**
 * High-performance on-device domain matcher.
 * Operates 100% locally with zero external network calls or cloud servers.
 */
class RuleMatcher private constructor() {

    private val blockedDomains = ConcurrentHashMap.newKeySet<String>()

    // Critical communication, OTP, RCS, and Telephony domains that MUST NEVER be blocked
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

    private val criticalCommunicationSuffixes = listOf(
        ".3gppnetwork.org",     // Global carrier IMS, VoLTE, VoWiFi, RCS, SMS over IP core network
        ".telephony.goog",       // Google RCS backbone
        ".jibe.google.com",      // Google Jibe RCS servers
        ".jibe.cloud",           // Google Jibe Cloud
        ".msg91.com",            // OTP gateway
        ".twilio.com",           // SMS/OTP gateway
        ".sinch.com",            // Carrier messaging & OTP
        ".infobip.com",          // Banking SMS/OTP
        ".gupshup.io",           // Messaging/OTP gateway
        ".karix.com",            // Banking OTP gateway
        ".karix.solutions",
        // Jio carrier & entertainment domains
        ".jio.com",
        ".ril.com",
        ".jiocinema.com",
        ".jiosaavn.com",
        // Amazon shopping, payments & asset CDN domains
        ".amazon.com",
        ".amazon.in",
        ".media-amazon.com",
        ".images-amazon.com",
        ".ssl-images-amazon.com",
        ".a2z.com"
    )

    // Explicit whitelist for banking, payment, and critical services to guarantee zero disruption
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

    fun loadRules(context: Context) {
        try {
            context.assets.open("blocklist.txt").use { inputStream ->
                BufferedReader(InputStreamReader(inputStream)).useLines { lines ->
                    lines.forEach { line ->
                        val trimmed = line.trim().lowercase()
                        if (trimmed.isNotEmpty() && !trimmed.startsWith("#")) {
                            blockedDomains.add(trimmed)
                        }
                    }
                }
            }
            Log.d(TAG, "Loaded ${blockedDomains.size} blocklist rules into memory.")
        } catch (e: Exception) {
            Log.e(TAG, "Error loading blocklist rules", e)
        }
    }

    /**
     * Checks if a domain is an ad/tracker domain.
     * Returns true if blocked, false if legitimate.
     */
    fun isBlocked(domain: String): Boolean {
        val clean = domain.trim().lowercase().removeSuffix(".")

        // 1. Critical OTP, RCS, Carrier IMS, and SMS delivery services are NEVER blocked
        if (criticalCommunicationDomains.contains(clean) ||
            criticalCommunicationSuffixes.any { clean.endsWith(it) }
        ) {
            return false
        }

        // 2. Safe domains and root banking services are never blocked
        if (guaranteedSafeDomains.contains(clean)) {
            return false
        }

        // 3. Direct match in blocklist
        if (blockedDomains.contains(clean)) {
            return true
        }

        // 4. Subdomain match (e.g., ad.doubleclick.net matches doubleclick.net)
        var parentDomain = clean
        while (parentDomain.contains(".")) {
            parentDomain = parentDomain.substringAfter(".", "")
            if (parentDomain.isNotEmpty() && blockedDomains.contains(parentDomain)) {
                return true
            }
        }

        return false
    }

    fun ruleCount(): Int = blockedDomains.size

    companion object {
        private const val TAG = "RuleMatcher"
        val instance by lazy { RuleMatcher() }
    }
}
