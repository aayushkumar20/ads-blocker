# Ads Blocker (Native Android & iOS)

[![Build Status](https://img.shields.io/badge/CI%2FCD-GitHub%20Actions-blue?style=for-the-badge&logo=githubactions)](https://github.com/aayushkumar20/ads-blocker/actions)
[![Platform](https://img.shields.io/badge/Platforms-Android%20%7C%20iOS-brightgreen?style=for-the-badge)](https://github.com/aayushkumar20/ads-blocker)
[![Privacy](https://img.shields.io/badge/Privacy-100%25%20On--Device-success?style=for-the-badge)](https://github.com/aayushkumar20/ads-blocker)
[![Filters](https://img.shields.io/badge/Filter%20Rules-77%2C632%20Active-orange?style=for-the-badge)](rules/blocklist.txt)
[![Banking Safety](https://img.shields.io/badge/Banking%20Apps-100%25%20Safe-blue?style=for-the-badge)](README.md#guaranteed-banking-safety)

A native, zero-server ad blocker built for **Android** (Kotlin) and **iOS** (Swift & SwiftUI). 

Blocks intrusive **in-app advertisements, video rewards, popups, web ads, and trackers** using a high-performance local on-device DNS sinkhole with a **single On/Off button**.

---

## App Preview (Real Screenshots)

| iOS App (SwiftUI) | Android App (Kotlin & Material 3) |
| :---: | :---: |
| <img src="screenshots/ios_real_screenshot.png" width="300" alt="iOS Real App Screenshot" /> | <img src="screenshots/android_real_screenshot.png" width="300" alt="Android Real App Screenshot" /> |

---

## Architecture: 100% On-Device • Zero Servers

Unlike commercial VPN ad blockers that route your private internet traffic through third-party servers, **Ads Blocker runs 100% on your phone's local loopback interface**:

```mermaid
graph TD
    A[Phone Apps & Browsers] -->|DNS Query Port 53| B[Local On-Device Engine]
    B -->|Check 77,632 Blocklist| C{Is Ad or Tracker?}
    C -->|YES: Ad Domain| D[Instant Sinkhole: Return 0.0.0.0]
    C -->|NO: Legitimate Domain| E[Direct Upstream DNS: 1.1.1.1]
    
    A -.->|All Banking & HTTPS Web Traffic| F[Native Wi-Fi / 5G Network Direct]
```

- **Zero Remote Proxies**: No third-party servers, no relay nodes, no cloud logging.
- **Zero Privacy Leakage**: Your browsing history and queries never leave your device.
- **Instant Response Time**: Blocked ad queries are answered in memory in under 1 millisecond (`0.0.0.0` for `A`, `::` for `AAAA`, and `NODATA` for other query types to avoid resolver retries).
- **Low Battery & CPU Usage**: Includes an in-memory TTL-aware LRU DNS cache (`DnsCache`), single-flight query coalescing, bounded upstream concurrency, and background rule/package initialization.

---

## Guaranteed Banking App Safety

Banking and payment apps (e.g. Google Pay, PhonePe, Paytm, BHIM, Chase, Bank of America, Wells Fargo, Citi, Amex, PayPal, Revolut, Monzo, HDFC, ICICI, SBI) frequently break or fail security checks with regular VPNs. 

### Why Banking Apps Work With Zero Issues Here:

1. **DNS-Only Route (`/32`)**:
   - The virtual TUN interface routes **only** the local DNS server address (`10.233.0.2/32`), **not** general device traffic (`0.0.0.0/0`).
   - 100% of standard HTTPS data, bank transactions, and socket connections bypass the tunnel completely and go directly to your Wi-Fi or cellular network.
2. **Zero SSL MITM / Certificate Pinning Intact**:
   - No custom root certificates are installed on your device. Banking apps that enforce strict TLS certificate pinning operate without triggering security warnings.
3. **Dynamic Banking App Auto-Bypass (Android)**:
   - When the service starts, it automatically inspects all installed apps on your device.
   - Any financial, banking, UPI, wallet, or investment application is **dynamically added to `builder.addDisallowedApplication(packageName)`**.
   - Those apps do not route through the VPN interface at all.
4. **Dedicated Financial Domain Whitelist**:
   - Core financial and payment gateway domains are permanently safeguarded in memory.

---

## In-App Ad Blocking: How It Works

Third-party apps and mobile games display ads by embedding SDKs (Google AdMob, Unity Ads, AppLovin, IronSource, Vungle, InMobi, Chartboost, etc.).

When an app requests an ad banner, interstitial, or video:
1. The app issues a DNS request for ad exchange endpoints (e.g., `ads.applovin.com` or `googleads.g.doubleclick.net`).
2. Our local DNS engine matches the domain against **77,632 rules** in memory.
3. It immediately returns `0.0.0.0`.
4. The ad SDK fails to download the advertisement, and the ad does not display.

*Note regarding YouTube & Instagram official apps: Ads served directly from first-party content CDNs (e.g. `*.googlevideo.com`) use the exact same server IP as video playback, so DNS-level filtering cannot split them without breaking the video. Web YouTube and third-party media players are fully filtered.*

---

## Downloading & Installing the Android APK

### Option A: Download from GitHub Actions (Automated CI/CD)
Every commit to the repository automatically triggers the GitHub Actions workflow to build fresh APKs:
1. Navigate to the [GitHub Actions tab](https://github.com/aayushkumar20/ads-blocker/actions).
2. Click on the latest workflow run.
3. Scroll down to **Artifacts** and download:
   - `AdsBlocker-Android-Debug-APK` (ready to install immediately)
   - `AdsBlocker-Android-Release-APK` (unsigned release build)

### Option B: Sideloading on Android Device
1. Transfer the `.apk` file to your phone (via USB, Google Drive, or direct download).
2. Open your device file manager and tap the `.apk`.
3. If prompted, enable **"Allow from this source"** in Android Settings.
4. Tap **Install** and open **Ads Blocker**.
5. Tap the central **Power Button** once to activate protection.

---

## Project Structure

```
Ads Blocker/
├── .github/workflows/
│   └── build.yml                        # GitHub Actions CI/CD Pipeline
├── rules/
│   └── blocklist.txt                    # 77,632 verified ad & tracker domains
├── android/                             # Native Android Project (Kotlin)
│   ├── app/
│   │   ├── build.gradle.kts
│   │   └── src/
│   │       ├── main/
│   │       │   ├── AndroidManifest.xml
│   │       │   ├── assets/blocklist.txt     # In-memory bundled rules
│   │       │   ├── java/com/adblocker/app/
│   │       │   │   ├── MainActivity.kt               # Single-button UI with glowing aura
│   │       │   │   ├── service/AdBlockerVpnService.kt# DNS-only VpnService with banking bypass
│   │       │   │   ├── engine/DnsCache.kt            # TTL-aware LRU DNS response cache
│   │       │   │   ├── engine/DnsParser.kt           # On-device DNS packet parser & synthesizer
│   │       │   │   ├── engine/RuleMatcher.kt         # Fast HashSet domain lookup
│   │       │   │   └── model/VpnState.kt             # Reactive UI state & live stats
│   │       │   └── res/                              # Modern dark UI layout & styles
│   │       └── test/
│   │           └── java/com/adblocker/app/engine/
│   │               └── DnsEngineTest.kt              # DNS parser, cache & rule matcher unit tests
│   ├── build.gradle.kts
│   ├── settings.gradle.kts
│   └── gradlew                          # Gradle wrapper executable
└── ios/                                 # Native iOS Project (Swift & SwiftUI)
    ├── AdsBlocker/
    │   ├── AdsBlockerApp.swift                   # SwiftUI app entry point
    │   ├── Views/ContentView.swift               # Single-button UI with animated glow ring
    │   ├── ViewModels/VpnManager.swift           # NETunnelProviderManager bridge
    │   ├── Resources/blocklist.txt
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

## Local Development & Build Commands

### Android
```bash
# Run unit tests and build Debug APK locally
cd android
./gradlew testDebugUnitTest assembleDebug

# Output APK location:
# android/app/build/outputs/apk/debug/app-debug.apk
```

### iOS
```bash
# Build with xcodebuild
cd ios
xcodebuild -project AdsBlocker.xcodeproj \
  -scheme AdsBlocker \
  -destination 'generic/platform=iOS Simulator' \
  clean build \
  CODE_SIGNING_ALLOWED=NO
```

---

## CI/CD Pipeline & Self-Hosted Mac Runner

The GitHub Actions workflow ([`.github/workflows/build.yml`](.github/workflows/build.yml)) targets a **self-hosted Apple Silicon macOS runner** (`[self-hosted, macOS, ARM64]`) instead of GitHub-hosted runners so builds run locally without macOS runner queue timeouts and reuse local Gradle/DerivedData caches.

### Pipeline Behavior
- **Path-filtered triggers:** On `push` and `pull_request` to `main`, `build-android` runs only when `android/**`, `rules/**`, or `.github/workflows/**` change, and `build-ios` runs only when `ios/**`, `rules/**`, or `.github/workflows/**` change.
- **Manual full build:** Triggering `workflow_dispatch` from the GitHub Actions tab always runs both `build-android` (unit tests + Debug/Release APKs) and `build-ios`.
- **Single-pass Gradle & incremental Xcode:** Android runs `./gradlew testDebugUnitTest assembleDebug assembleRelease` with `org.gradle.caching=true` and `org.gradle.parallel=true` (`android/gradle.properties`); iOS runs incremental `xcodebuild` without `clean`.

### Managing the Runner on Mac (`~/actions-runner`)
The runner is installed as a macOS `LaunchAgent` so it starts automatically on login:
```bash
cd ~/actions-runner
./svc.sh status    # Check runner status
./svc.sh restart   # Restart runner service
./svc.sh stop      # Stop runner service
```

- **Local prerequisites:** JDK 17 (`/Library/Java/JavaVirtualMachines/jdk-17.0.2.jdk` or `java_home -v 17`), Android SDK (`~/Library/Android/sdk`), and Xcode (`xcode-select -p` pointing to `/Applications/Xcode.app/Contents/Developer`).
- **Availability & security:** Keep this Mac awake/online for jobs to execute, and keep the repository **private** when using a self-hosted runner on a personal machine so untrusted pull requests cannot execute code locally.

---

## Single-Button Usage

1. **Activate**: Tap the central button. The outer aura pulses active emerald green, status switches to **PROTECTION ACTIVE**, and background filtering engages.
2. **Deactivate**: Tap the button again at any time to return to standby mode.
3. **Background Persistence**: The protection runs continuously in the background through Android's foreground service and iOS's NetworkExtension until explicitly toggled off.
