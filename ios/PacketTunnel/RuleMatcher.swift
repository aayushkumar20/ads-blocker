import Foundation

/// High-performance on-device domain matcher for iOS.
/// Zero external servers or tracking.
public class RuleMatcher {
    public static let shared = RuleMatcher()
    
    private var blockedDomains = Set<String>()
    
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
        "paytm.com"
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
        
        // Banking & safe domains are always exempt
        if guaranteedSafeDomains.contains(clean) {
            return false
        }
        
        // Direct match
        if blockedDomains.contains(clean) {
            return true
        }
        
        // Subdomain match (e.g., ad.doubleclick.net matches doubleclick.net)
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
