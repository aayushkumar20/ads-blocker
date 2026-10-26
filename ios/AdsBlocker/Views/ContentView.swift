import SwiftUI

struct ContentView: View {
    @StateObject private var vpnManager = VpnManager()
    @State private var isPulsing = false
    
    // Sleek Dark Cyberpunk Theme Colors
    private let bgDark = Color(red: 11/255, green: 14/255, blue: 20/255)
    private let cardBg = Color(red: 21/255, green: 27/255, blue: 38/255)
    private let cardBorder = Color(red: 34/255, green: 43/255, blue: 61/255)
    private let accentActive = Color(red: 0/255, green: 230/255, blue: 118/255)
    private let accentInactive = Color(red: 74/255, green: 85/255, blue: 104/255)
    private let textSecondary = Color(red: 142/255, green: 154/255, blue: 168/255)
    private let shieldBlue = Color(red: 0/255, green: 176/255, blue: 255/255)
    
    var body: some View {
        ZStack {
            bgDark.ignoresSafeArea()
            
            VStack(spacing: 28) {
                // Top Header
                VStack(spacing: 6) {
                    Text("ADS BLOCKER")
                        .font(.system(size: 24, weight: .bold, design: .rounded))
                        .foregroundColor(.white)
                        .tracking(2)
                    
                    Text("77,000+ Filters Active • Zero Server Logging")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(textSecondary)
                }
                .padding(.top, 24)
                
                Spacer()
                
                // Central Power Button with Animated Glow Ring
                ZStack {
                    // Pulsing Outer Aura
                    Circle()
                        .stroke(vpnManager.isActivated ? accentActive.opacity(0.3) : accentInactive.opacity(0.15), lineWidth: 3)
                        .frame(width: 210, height: 210)
                        .scaleEffect(isPulsing && vpnManager.isActivated ? 1.18 : 1.0)
                        .opacity(isPulsing && vpnManager.isActivated ? 0.3 : 0.8)
                        .animation(
                            vpnManager.isActivated ?
                                Animation.easeInOut(duration: 1.8).repeatForever(autoreverses: true) :
                                .default,
                            value: isPulsing
                        )
                    
                    // Button Outer Frame
                    Circle()
                        .fill(cardBg)
                        .frame(width: 170, height: 170)
                        .overlay(
                            Circle()
                                .stroke(vpnManager.isActivated ? accentActive : accentInactive, lineWidth: 3)
                        )
                        .shadow(
                            color: vpnManager.isActivated ? accentActive.opacity(0.4) : Color.clear,
                            radius: 20, x: 0, y: 0
                        )
                    
                    // Clickable Power Icon Button
                    Button(action: {
                        let generator = UIImpactFeedbackGenerator(style: .medium)
                        generator.impactOccurred()
                        vpnManager.toggleProtection()
                    }) {
                        Image(systemName: "power")
                            .font(.system(size: 56, weight: .semibold))
                            .foregroundColor(vpnManager.isActivated ? accentActive : accentInactive)
                            .frame(width: 170, height: 170)
                    }
                }
                .onAppear {
                    isPulsing = true
                }
                
                // Status Description
                VStack(spacing: 4) {
                    Text(vpnManager.statusText)
                        .font(.system(size: 17, weight: .bold, design: .rounded))
                        .foregroundColor(vpnManager.isActivated ? accentActive : accentInactive)
                        .tracking(1.5)
                    
                    Text(vpnManager.isActivated ? "Tap to Deactivate" : "Tap to Activate Protection")
                        .font(.system(size: 13))
                        .foregroundColor(textSecondary)
                }
                
                Spacer()
                
                // Banking Safe Mode Info Card
                HStack(spacing: 14) {
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 28))
                        .foregroundColor(shieldBlue)
                    
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Banking Safe Mode")
                            .font(.system(size: 14, weight: .bold))
                            .foregroundColor(.white)
                        
                        Text("Direct safe bypass for all banking & payment apps")
                            .font(.system(size: 12))
                            .foregroundColor(textSecondary)
                    }
                    
                    Spacer()
                }
                .padding(16)
                .background(cardBg)
                .cornerRadius(16)
                .overlay(
                    RoundedRectangle(cornerRadius: 16)
                        .stroke(cardBorder, lineWidth: 1)
                )
                .padding(.horizontal, 24)
                
                // Stats Card
                VStack(spacing: 4) {
                    Text("\(vpnManager.blockedCount)")
                        .font(.system(size: 34, weight: .bold, design: .rounded))
                        .foregroundColor(.white)
                    
                    Text("Ads & Trackers Blocked")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(textSecondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 18)
                .background(cardBg)
                .cornerRadius(16)
                .overlay(
                    RoundedRectangle(cornerRadius: 16)
                        .stroke(cardBorder, lineWidth: 1)
                )
                .padding(.horizontal, 24)
                .padding(.bottom, 24)
            }
        }
    }
}

#Preview {
    ContentView()
}
