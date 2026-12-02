import Foundation

/// The packet loss probe (SPEC10 §2.5): a standard DNS query, A record of `name`, recursion
/// desired, whose 16-bit ID is the packet's sequence number. Only the header and the question are
/// read from an answer; its records are never used.
enum DNSProbePacket {
    static let name = "speed.cloudflare.com"
    private static let typeA: UInt16 = 1
    private static let classIN: UInt16 = 1

    /// The query datagram.
    static func query(id: UInt16, name: String = name) -> Data {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(18 + name.utf8.count)
        append(id, to: &bytes)
        append(0x0100, to: &bytes) // QR 0, opcode 0 (query), RD 1.
        append(1, to: &bytes) // QDCOUNT
        append(0, to: &bytes) // ANCOUNT
        append(0, to: &bytes) // NSCOUNT
        append(0, to: &bytes) // ARCOUNT
        for label in name.split(separator: ".") {
            let utf8 = Array(label.utf8.prefix(63))
            bytes.append(UInt8(utf8.count))
            bytes += utf8
        }
        bytes.append(0)
        append(typeA, to: &bytes)
        append(classIN, to: &bytes)
        return Data(bytes)
    }

    /// The ID of a datagram that is an answer to our question (any response code, also
    /// truncated); nil for anything else: a query, another opcode, another or a compressed
    /// question, or a short or malformed packet.
    static func responseID(_ datagram: Data, name: String = name) -> UInt16? {
        let bytes = [UInt8](datagram)
        guard bytes.count >= 12 else { return nil }
        let flags = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        guard flags & 0x8000 != 0, (flags >> 11) & 0x0F == 0 else { return nil }
        guard read16(bytes, 4) == 1 else { return nil }
        var offset = 12
        var labels: [String] = []
        while true {
            guard offset < bytes.count else { return nil }
            let length = Int(bytes[offset])
            offset += 1
            if length == 0 { break }
            // A pointer or a reserved label type: the question is always written out in full.
            guard length <= 63, offset + length <= bytes.count else { return nil }
            labels.append(String(decoding: bytes[offset..<offset + length], as: UTF8.self))
            offset += length
        }
        guard offset + 4 <= bytes.count,
              read16(bytes, offset) == typeA, read16(bytes, offset + 2) == classIN,
              labels.joined(separator: ".").lowercased() == name.lowercased() else { return nil }
        return read16(bytes, 0)
    }

    private static func append(_ value: UInt16, to bytes: inout [UInt8]) {
        bytes.append(UInt8(value >> 8))
        bytes.append(UInt8(value & 0xFF))
    }

    private static func read16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }
}
