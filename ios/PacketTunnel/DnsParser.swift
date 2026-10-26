import Foundation

/// Pure on-device DNS UDP packet parsing and response generation for iOS.
public struct DnsParser {
    
    /// Extracts the requested domain name from raw DNS packet data.
    public static func extractDomainName(data: Data, offset: Int) -> (domain: String, qType: UInt16)? {
        guard data.count >= offset + 12 else { return nil }
        
        let qdCount = (UInt16(data[offset + 4]) << 8) | UInt16(data[offset + 5])
        guard qdCount > 0 else { return nil }
        
        var pos = offset + 12
        var labels: [String] = []
        
        while pos < data.count {
            let len = Int(data[pos])
            pos += 1
            
            if len == 0 { break }
            if (len & 0xC0) == 0xC0 {
                pos += 1
                break
            }
            
            guard pos + len <= data.count else { return nil }
            let labelData = data.subdata(in: pos..<(pos + len))
            if let label = String(data: labelData, encoding: .ascii) {
                labels.append(label)
            }
            pos += len
        }
        
        var qType: UInt16 = 1 // Default A record
        if pos + 2 <= data.count {
            qType = (UInt16(data[pos]) << 8) | UInt16(data[pos + 1])
        }
        
        return (labels.joined(separator: "."), qType)
    }
    
    /// Synthesizes a DNS response packet resolving to 0.0.0.0 (A record) to sinkhole ad requests.
    public static func buildBlockedResponse(queryPacket: Data, offset: Int, length: Int) -> Data {
        var resp = Data()
        
        // 1. Transaction ID (2 bytes)
        resp.append(queryPacket[offset])
        resp.append(queryPacket[offset + 1])
        
        // 2. Flags: Standard query response, No error (0x8180)
        resp.append(contentsOf: [0x81, 0x80])
        
        // 3. QDCOUNT = 1, ANCOUNT = 1, NSCOUNT = 0, ARCOUNT = 0
        resp.append(contentsOf: [0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])
        
        // 4. Copy Question section from original query
        var qPos = offset + 12
        let qStart = qPos
        while qPos < offset + length {
            let len = Int(queryPacket[qPos])
            qPos += 1
            if len == 0 { break }
            qPos += len
        }
        qPos += 4 // Include QTYPE and QCLASS
        
        if qPos <= offset + length {
            resp.append(queryPacket.subdata(in: qStart..<qPos))
        }
        
        // 5. Answer section:
        // Name pointer (0xc00c points to original Question name)
        resp.append(contentsOf: [0xc0, 0x0c])
        // Type A (0x0001), Class IN (0x0001)
        resp.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        // TTL = 300s (0x0000012c)
        resp.append(contentsOf: [0x00, 0x00, 0x01, 0x2c])
        // RDLENGTH = 4 bytes (IPv4)
        resp.append(contentsOf: [0x00, 0x04])
        // RDATA = 0.0.0.0
        resp.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
        
        return resp
    }
}
