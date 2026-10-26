import Foundation
import NetworkExtension
import Combine

/// Manages the on-device VPN tunnel state from SwiftUI.
@MainActor
public class VpnManager: ObservableObject {
    
    @Published public var isActivated: Bool = false
    @Published public var status: NEVPNStatus = .disconnected
    @Published public var blockedCount: Int = 0
    @Published public var statusText: String = "PROTECTION OFF"
    
    private var vpnManager: NETunnelProviderManager?
    private var cancellables = Set<AnyCancellable>()
    
    public init() {
        loadManager()
        observeVpnStatus()
    }
    
    private func loadManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            
            if let existingManager = managers?.first {
                self.vpnManager = existingManager
                self.updateStatus(existingManager.connection.status)
            } else {
                let newManager = NETunnelProviderManager()
                let protocolConfiguration = NETunnelProviderProtocol()
                protocolConfiguration.providerBundleIdentifier = "com.adblocker.app.PacketTunnel"
                protocolConfiguration.serverAddress = "127.0.0.1" // Local loopback, zero external servers
                
                newManager.protocolConfiguration = protocolConfiguration
                newManager.localizedDescription = "Ads Blocker (On-Device)"
                newManager.isEnabled = true
                
                newManager.saveToPreferences { saveError in
                    if saveError == nil {
                        self.vpnManager = newManager
                    }
                }
            }
        }
    }
    
    private func observeVpnStatus() {
        NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                guard let self = self, let connection = self.vpnManager?.connection else { return }
                self.updateStatus(connection.status)
            }
            .store(in: &cancellables)
    }
    
    private func updateStatus(_ newStatus: NEVPNStatus) {
        self.status = newStatus
        switch newStatus {
        case .connected:
            self.isActivated = true
            self.statusText = "PROTECTION ACTIVE"
        case .connecting:
            self.isActivated = false
            self.statusText = "CONNECTING..."
        case .disconnecting:
            self.isActivated = false
            self.statusText = "DISCONNECTING..."
        default:
            self.isActivated = false
            self.statusText = "PROTECTION OFF"
        }
    }
    
    public func toggleProtection() {
        guard let manager = vpnManager else {
            loadManager()
            return
        }
        
        manager.loadFromPreferences { [weak self] _ in
            guard let self = self else { return }
            
            if self.isActivated || manager.connection.status == .connected {
                manager.connection.stopVPNTunnel()
            } else {
                manager.isEnabled = true
                manager.saveToPreferences { saveError in
                    guard saveError == nil else { return }
                    do {
                        try manager.connection.startVPNTunnel()
                    } catch {
                        print("Failed to start tunnel: \(error)")
                    }
                }
            }
        }
    }
}
