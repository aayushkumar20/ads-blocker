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
        "wise.com"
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

        // Safe domains and banking services are never blocked
        if (guaranteedSafeDomains.contains(clean)) {
            return false
        }

        // Direct match
        if (blockedDomains.contains(clean)) {
            return true
        }

        // Subdomain match (e.g., ad.doubleclick.net matches doubleclick.net)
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
