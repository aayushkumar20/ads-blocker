import Foundation

/// High-performance on-device domain matcher for iOS.
/// Zero external servers or tracking.
public class RuleMatcher {
    public static let shared = RuleMatcher()
    
    private var blockedDomains = Set<String>()
    
    // Critical communication, OTP, RCS, and Telephony domains that MUST NEVER be blocked
    private let criticalCommunicationDomains: Set<String> = [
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
        "appleid.apple.com",
        "gsa.apple.com",
        "setup.icloud.com",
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
    ]

    private let criticalCommunicationSuffixes: [String] = [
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
    ]

    // Explicit whitelist for banking and critical financial services
    private let guaranteedSafeDomains: Set<String> = [
        "google.com",
        "googlevideo.com",
        "youtube.com",
        "apple.com",
        "icloud.com",
        "chase.com",
        "bankofamerica.com",
        "wellsfargo.com",
        "citi.com",
        "paypal.com",
        "revolut.com",
        "monzo.com",
        "wise.com",
        "hdfcbank.com",
        "icicibank.com",
        "sbi.co.in",
        "phonepe.com",
        "paytm.com",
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
    ]
    
    private init() {
        loadRules()
    }
    
    public func loadRules() {
        guard let url = Bundle.main.url(forResource: "blocklist", withExtension: "txt") ??
                        Bundle(for: RuleMatcher.self).url(forResource: "blocklist", withExtension: "txt") else {
            return
        }
        
        do {
            let content = try String(contentsOf: url, encoding: .utf8)
            let lines = content.components(separatedBy: .newlines)
            for rawLine in lines {
                let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if !trimmed.isEmpty && !trimmed.hasPrefix("#") {
                    blockedDomains.insert(trimmed)
                }
            }
        } catch {
            print("Failed to read blocklist file: \(error)")
        }
    }
    
    /// Checks if a domain is an ad/tracker domain.
    public func isBlocked(domain: String) -> Bool {
        var clean = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if clean.hasSuffix(".") {
            clean.removeLast()
        }
        
        // 1. Critical OTP, RCS, Carrier IMS, and SMS delivery services are NEVER blocked
        if criticalCommunicationDomains.contains(clean) ||
            criticalCommunicationSuffixes.contains(where: { clean.hasSuffix($0) }) {
            return false
        }

        // 2. Banking & safe domains are always exempt
        if guaranteedSafeDomains.contains(clean) {
            return false
        }
        
        // 3. Direct match
        if blockedDomains.contains(clean) {
            return true
        }
        
        // 4. Subdomain match (e.g., ad.doubleclick.net matches doubleclick.net)
        var parts = clean.components(separatedBy: ".")
        while parts.count > 1 {
            parts.removeFirst()
            let parent = parts.joined(separator: ".")
            if blockedDomains.contains(parent) {
                return true
            }
        }
        
        return false
    }
    
    public var ruleCount: Int {
        return blockedDomains.count
    }
}
