import NetworkExtension
import Network
import os.log

/// On-Device Local Packet Tunnel Provider for iOS.
/// Intercepts DNS queries locally to filter ads.
/// Banking apps and standard internet traffic bypass the tunnel directly.
class PacketTunnelProvider: NEPacketTunnelProvider {
    
    private let log = OSLog(subsystem: "com.adblocker.app", category: "PacketTunnel")
    private var isRunning = false
    
    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        os_log("Starting on-device Ads Blocker tunnel...", log: log, type: .info)
        
        // 100% On-device loopback tunnel address
        let tunnelNetworkSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        
        // Virtual interface IPv4 settings
        let ipv4Settings = NEIPv4Settings(addresses: ["10.233.0.1"], subnetMasks: ["255.255.255.255"])
        
        // CRITICAL: Route ONLY the DNS server IP (10.233.0.2/32), NOT the default route (0.0.0.0/0).
        // This guarantees that all banking apps, HTTPS calls, and general traffic bypass the tunnel!
        ipv4Settings.includedRoutes = [
            NEIPv4Route(destinationAddress: "10.233.0.2", subnetMask: "255.255.255.255")
        ]
        tunnelNetworkSettings.ipv4Settings = ipv4Settings
        
        // Configure DNS settings to route through our local sinkhole
        let dnsSettings = NEDNSSettings(servers: ["10.233.0.2"])
        dnsSettings.matchDomains = [""] // Intercept all DNS domain queries
        tunnelNetworkSettings.dnsSettings = dnsSettings
        
        // Load rules into memory
        RuleMatcher.shared.loadRules()
        
        setTunnelNetworkSettings(tunnelNetworkSettings) { [weak self] error in
            if let error = error {
                os_log("Failed to set tunnel network settings: %{public}@", log: self?.log ?? .default, type: .error, error.localizedDescription)
                completionHandler(error)
                return
            }
            
            self?.isRunning = true
            self?.readPackets()
            os_log("Ads Blocker tunnel active. Zero server logging.", log: self?.log ?? .default, type: .info)
            completionHandler(nil)
        }
    }
    
    private func readPackets() {
        guard isRunning else { return }
        
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self, self.isRunning else { return }
            
            for packet in packets {
                self.processPacket(packet)
            }
            
            self.readPackets()
        }
    }
    
    private func processPacket(_ packet: Data) {
        // Minimum IPv4 (20) + UDP (8) + DNS Header (12) = 40 bytes
        guard packet.count >= 40 else { return }
        
        let version = (packet[0] >> 4) & 0x0F
        guard version == 4 else { return } // IPv4 only
        
        let headerLen = Int(packet[0] & 0x0F) * 4
        let protocolType = packet[9]
        guard protocolType == 17 else { return } // UDP only
        
        guard packet.count >= headerLen + 8 else { return }
        let dstPort = (UInt16(packet[headerLen + 2]) << 8) | UInt16(packet[headerLen + 3])
        guard dstPort == 53 else { return } // Port 53 (DNS) only
        
        let dnsOffset = headerLen + 8
        let dnsLength = packet.count - dnsOffset
        guard dnsLength >= 12 else { return }
        
        guard let (domain, _) = DnsParser.extractDomainName(data: packet, offset: dnsOffset) else {
            return
        }
        
        if RuleMatcher.shared.isBlocked(domain: domain) {
            os_log("BLOCKED AD: %{public}@", log: self.log, type: .info, domain)
            let blockedDns = DnsParser.buildBlockedResponse(queryPacket: packet, offset: dnsOffset, length: dnsLength)
            let respPacket = buildIpUdpPacket(originalPacket: packet, dnsPayload: blockedDns)
            self.packetFlow.writePackets([respPacket], withProtocols: [NSNumber(value: AF_INET)])
        } else {
            // Forward legitimate domain to Cloudflare 1.1.1.1 upstream
            forwardToUpstream(queryData: packet.subdata(in: dnsOffset..<packet.count)) { [weak self] responseData in
                guard let self = self, let responseData = responseData else { return }
                let respPacket = self.buildIpUdpPacket(originalPacket: packet, dnsPayload: responseData)
                self.packetFlow.writePackets([respPacket], withProtocols: [NSNumber(value: AF_INET)])
            }
        }
    }
    
    private func forwardToUpstream(queryData: Data, completion: @escaping (Data?) -> Void) {
        let endpoint = NWEndpoint.hostPort(host: "1.1.1.1", port: 53)
        let connection = NWConnection(to: endpoint, using: .udp)
        
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                connection.send(content: queryData, completion: .contentProcessed({ sendError in
                    if sendError != nil {
                        connection.cancel()
                        completion(nil)
                        return
                    }
                    
                    connection.receive(minimumIncompleteLength: 12, maximumLength: 1500) { data, _, _, _ in
                        connection.cancel()
                        completion(data)
                    }
                }))
            } else if case .failed = state {
                connection.cancel()
                completion(nil)
            }
        }
        
        connection.start(queue: .global())
    }
    
    private func buildIpUdpPacket(originalPacket: Data, dnsPayload: Data) -> Data {
        let totalLen = 20 + 8 + dnsPayload.count
        var resp = Data(count: totalLen)
        
        resp[0] = 0x45
        resp[1] = 0x00
        resp[2] = UInt8((totalLen >> 8) & 0xFF)
        resp[3] = UInt8(totalLen & 0xFF)
        resp[4] = 0x00
        resp[5] = 0x00
        resp[6] = 0x40
        resp[7] = 0x00
        resp[8] = 64
        resp[9] = 17 // UDP
        
        // Swap Source and Destination IPs
        resp[12...15] = originalPacket[16...19] // Src IP = Orig Dst IP
        resp[16...19] = originalPacket[12...15] // Dst IP = Orig Src IP
        
        // Compute IP checksum
        let ipChecksum = computeChecksum(data: resp, offset: 0, length: 20)
        resp[10] = UInt8((ipChecksum >> 8) & 0xFF)
        resp[11] = UInt8(ipChecksum & 0xFF)
        
        // UDP Header
        resp[20] = originalPacket[22] // Src Port = Orig Dst Port
        resp[21] = originalPacket[23]
        resp[22] = originalPacket[20] // Dst Port = Orig Src Port
        resp[23] = originalPacket[21]
        
        let udpLen = 8 + dnsPayload.count
        resp[24] = UInt8((udpLen >> 8) & 0xFF)
        resp[25] = UInt8(udpLen & 0xFF)
        resp[26] = 0x00
        resp[27] = 0x00
        
        // DNS Payload
        resp.replaceSubrange(28..<totalLen, with: dnsPayload)
        
        return resp
    }
    
    private func computeChecksum(data: Data, offset: Int, length: Int) -> UInt16 {
        var sum: UInt32 = 0
        var i = offset
        while i < offset + length {
            let high = UInt32(data[i])
            let low = (i + 1 < offset + length) ? UInt32(data[i + 1]) : 0
            sum += (high << 8) | low
            i += 2
        }
        while (sum >> 16) > 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16((~sum) & 0xFFFF)
    }
    
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        isRunning = false
        os_log("Ads Blocker tunnel stopped.", log: log, type: .info)
        completionHandler()
    }
}
