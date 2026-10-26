# Ads Blocker (Native Android & iOS)

A 100% on-device, zero-server native ad blocker for **Android** (Kotlin) and **iOS** (Swift/SwiftUI).

Blocks intrusive advertisements, tracking scripts, and telemetric domains across web browsers and apps using an on-device local DNS sinkhole with a **single On/Off button**.

---

## Key Highlights

- **100% On-Device (Zero Remote Servers)**:
  - Runs entirely on your phone via a local virtual loopback interface.
  - Zero external servers, zero proxies, zero third-party relays, and zero telemetry.
  - No data or DNS queries ever leave your device to an unknown server.
- **Guaranteed Banking & Payment App Safety**:
  - **DNS-Only Route (`/32`)**: The local tunnel routes *only* the local DNS address (`10.233.0.2/32`), NOT general device traffic (`0.0.0.0/0`). All normal HTTPS web traffic and bank transactions go directly through your cellular / Wi-Fi network.
  - **Zero MITM / SSL Alteration**: Does not install foreign root certificates or inspect encrypted payloads. Certificate pinning in banking apps remains 100% intact.
  - **Auto-Exclusion (Android)**: Banking and payment apps (e.g. Google Pay, Paytm, PhonePe, Chase, Bank of America, PayPal, Revolut, etc.) are automatically excluded from the VPN tunnel via `VpnService.Builder.addDisallowedApplication()`.
  - **Strict Domain Whitelist**: Dedicated whitelist for financial institutions, ensuring zero false-positive blockages.
- **Single-Button Control**:
  - One interactive power button in the app to activate or deactivate protection.
  - Runs in the background as a foreground service on Android and NetworkExtension tunnel on iOS until toggled off.
- **High-Performance In-Memory Filtering**:
  - Fast Trie/HashSet matcher loaded directly from bundled rules (`blocklist.txt`).
  - Synthesizes `0.0.0.0` A-record responses instantly for ad domains.
  - Safely resolves legitimate domains directly via standard upstream DNS (`1.1.1.1`).

---

## Project Structure

```
Ads Blocker/
├── README.md                      # Documentation & Architecture
├── rules/
│   └── blocklist.txt              # Curated ad & tracker domain blocklist
├── android/                       # Native Android Project (Kotlin)
│   ├── app/
│   │   ├── build.gradle.kts
│   │   └── src/main/
│   │       ├── AndroidManifest.xml
│   │       ├── assets/blocklist.txt
│   │       ├── java/com/adblocker/app/
│   │       │   ├── MainActivity.kt               # Single-button UI & animation
│   │       │   ├── service/AdBlockerVpnService.kt# Local VpnService engine
│   │       │   ├── engine/DnsParser.kt           # On-device DNS packet handler
│   │       │   ├── engine/RuleMatcher.kt         # In-memory rule matcher & whitelist
│   │       │   └── model/VpnState.kt             # Reactive UI state & counter
│   │       └── res/                              # Modern dark UI layout & styles
│   ├── build.gradle.kts
│   └── settings.gradle.kts
└── ios/                           # Native iOS Project (Swift & SwiftUI)
    ├── AdsBlocker/
    │   ├── AdsBlockerApp.swift                   # SwiftUI app entry point
    │   ├── Views/ContentView.swift               # Single-button UI with glowing aura
    │   ├── ViewModels/VpnManager.swift           # NETunnelProviderManager bridge
    │   ├── Resources/blocklist.txt               # Bundled filter rules
    │   └── Info.plist
    ├── PacketTunnel/                             # NetworkExtension Target
    │   ├── PacketTunnelProvider.swift            # NEPacketTunnelProvider DNS engine
    │   ├── DnsParser.swift                       # Swift DNS packet parser
    │   ├── RuleMatcher.swift                     # Fast domain lookup & whitelist
    │   ├── blocklist.txt
    │   └── Info.plist
    └── AdsBlocker.xcodeproj                      # Complete Xcode project file
```

---

## Getting Started

### Android (Kotlin)
1. Open the `android/` directory in **Android Studio** (Hedgehog, Iguana, or later).
2. Allow Gradle sync to complete with JDK 17.
3. Run the app on an Android device or emulator (Android 8.0+ / API 26+).
4. Tap the central **Power Button** once to activate protection. Android will show a standard one-time prompt to allow the local VPN.
5. Once activated, the glowing ring turns active green, and ads are blocked system-wide.

### iOS (Swift & SwiftUI)
1. Open `ios/AdsBlocker.xcodeproj` in **Xcode 15+**.
2. Under **Signing & Capabilities** for both `AdsBlocker` and `PacketTunnel` targets:
   - Select your Apple Developer Team.
   - Ensure the `Network Extensions` capability is enabled with `Packet Tunnel` selected.
3. Build and run on an iOS device or Simulator (iOS 16+).
4. Tap the central **Power Button**. iOS will show a one-time prompt asking to add VPN Configurations.
5. Tap **Allow** and authenticate. Protection is now active in the background.

---

## Technical Details: Why Banking Apps Are Unaffected

| Feature | Standard VPN / Proxy | **This Ads Blocker** |
| :--- | :--- | :--- |
| **External Servers** | Routes traffic to remote servers | **0 servers** (100% on-device loopback) |
| **IP Routing Scope** | `0.0.0.0/0` (intercepts everything) | **Only `10.233.0.2/32`** (DNS only) |
| **HTTPS Traffic** | May attempt SSL termination / MITM | **Untouched** (Direct device-to-bank) |
| **Banking SSL Pinning** | Fails or raises fraud alerts | **Intact & 100% Passthrough** |
| **Package Exclusion** | Usually absent | **Auto-excludes banking apps on Android** |
| **Telemetry / Data Logging** | High risk of privacy leaks | **Zero logs stored or sent anywhere** |
