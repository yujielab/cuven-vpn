import XCTest
@testable import Cuven

/// 本机回环（模拟定位）: the reflector bounces only TCP/IPv4 to 10.7.0.1 (never the lockdown port), swaps the two
/// addresses without touching ports or either checksum, and stands down when 10.7.0.1 is a real on-link or tunnel
/// address. Pure, so the Linux XCTests run it.
final class LoopbackReflectorTests: XCTestCase {
    // MARK: Builders

    private static let device: [UInt8] = [198, 18, 3, 4]
    private static let target = LoopbackReflector.targetIPv4 // 10.7.0.1

    /// A one's-complement 16-bit sum over `bytes`, big-endian, with an odd tail byte padded. Over a header or segment
    /// that already carries its checksum the folded sum is 0xffff.
    private static func onesComplementSum(_ bytes: [UInt8]) -> UInt16 {
        var total: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            total += UInt32(bytes[index]) << 8 | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { total += UInt32(bytes[index]) << 8 }
        while total >> 16 != 0 { total = (total & 0xffff) + (total >> 16) }
        return UInt16(total & 0xffff)
    }

    private static func checksum(_ bytes: [UInt8]) -> UInt16 { ~onesComplementSum(bytes) }

    /// An IPv4 packet (20-byte header, no options) with `ipProtocol`, valid header and (for TCP/UDP) transport
    /// checksums. For TCP the segment is a 20-byte header plus `payload`, carrying `srcPort`/`dstPort`.
    private static func packet(ipProtocol: UInt8, source: [UInt8], destination: [UInt8],
                               srcPort: UInt16 = 40000, dstPort: UInt16 = 49152,
                               payload: [UInt8] = []) -> Data {
        var transport: [UInt8]
        switch ipProtocol {
        case 6: // TCP: ports, seq, ack, offset, flags, window, checksum, urgent, payload.
            transport = [UInt8(srcPort >> 8), UInt8(srcPort & 0xff), UInt8(dstPort >> 8), UInt8(dstPort & 0xff),
                         0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0] + payload
        case 17: // UDP: ports, length, checksum, payload.
            let length = UInt16(8 + payload.count)
            transport = [UInt8(srcPort >> 8), UInt8(srcPort & 0xff), UInt8(dstPort >> 8), UInt8(dstPort & 0xff),
                         UInt8(length >> 8), UInt8(length & 0xff), 0, 0] + payload
        default:
            transport = payload
        }
        let totalLength = UInt16(20 + transport.count)
        var header: [UInt8] = [0x45, 0x00, UInt8(totalLength >> 8), UInt8(totalLength & 0xff),
                               0, 1, 0x40, 0x00, 64, ipProtocol, 0, 0] + source + destination
        let headerChecksum = checksum(header)
        header[10] = UInt8(headerChecksum >> 8)
        header[11] = UInt8(headerChecksum & 0xff)
        if ipProtocol == 6 {
            let pseudo = source + destination + [0, 6, UInt8(transport.count >> 8), UInt8(transport.count & 0xff)]
            let sum = checksum(pseudo + transport)
            transport[16] = UInt8(sum >> 8) // TCP checksum at offset 16…17 of the segment
            transport[17] = UInt8(sum & 0xff)
        } else if ipProtocol == 17 {
            let pseudo = source + destination + [0, 17, UInt8(transport.count >> 8), UInt8(transport.count & 0xff)]
            let sum = checksum(pseudo + transport)
            transport[6] = UInt8(sum >> 8) // UDP checksum at offset 6…7
            transport[7] = UInt8(sum & 0xff)
        }
        return Data(header + transport)
    }

    /// Whether the IPv4 header checksum and (for TCP) the TCP checksum are valid: the folded sum over each, with its
    /// checksum field included, is 0xffff.
    private static func checksumsValid(_ data: Data) -> Bool {
        let bytes = [UInt8](data)
        let headerLength = Int(bytes[0] & 0x0f) * 4
        guard onesComplementSum(Array(bytes[0..<headerLength])) == 0xffff else { return false }
        guard bytes[9] == 6 else { return true }
        let segment = Array(bytes[headerLength...])
        let pseudo = Array(bytes[12..<16]) + Array(bytes[16..<20])
            + [0, 6, UInt8(segment.count >> 8), UInt8(segment.count & 0xff)]
        return onesComplementSum(pseudo + segment) == 0xffff
    }

    // MARK: Reflection

    func testReflectsTCPToTargetAndKeepsChecksumsAndPorts() throws {
        let original = Self.packet(ipProtocol: 6, source: Self.device, destination: Self.target,
                                   srcPort: 40000, dstPort: 49152, payload: [0xAB, 0xCD, 0xEF])
        XCTAssertTrue(Self.checksumsValid(original), "the test packet itself is valid")
        let reflected = try XCTUnwrap(LoopbackReflector.reflected(original))
        let out = [UInt8](reflected)
        // Addresses swapped.
        XCTAssertEqual(Array(out[12..<16]), Self.target, "source becomes 10.7.0.1")
        XCTAssertEqual(Array(out[16..<20]), Self.device, "destination becomes the device")
        // Ports untouched (offsets 20..23: src then dst).
        XCTAssertEqual(Array(out[20..<24]), [UInt8(40000 >> 8), UInt8(40000 & 0xff), UInt8(49152 >> 8), UInt8(49152 & 0xff)])
        // Both checksums still valid, length unchanged, nothing else moved.
        XCTAssertTrue(Self.checksumsValid(reflected), "swapping the addresses keeps both checksums valid")
        XCTAssertEqual(reflected.count, original.count)
        XCTAssertEqual(Array(out[0..<12]), Array([UInt8](original)[0..<12]), "header before the addresses is unchanged")
        XCTAssertEqual(Array(out[24...]), Array([UInt8](original)[24...]), "the TCP payload is unchanged")
    }

    func testDoesNotReflectNonMatching() {
        // UDP to the target.
        XCTAssertNil(LoopbackReflector.reflected(
            Self.packet(ipProtocol: 17, source: Self.device, destination: Self.target)))
        // TCP to another host.
        XCTAssertNil(LoopbackReflector.reflected(
            Self.packet(ipProtocol: 6, source: Self.device, destination: [10, 7, 0, 2])))
        // TCP to the target, but the lockdown service port.
        XCTAssertNil(LoopbackReflector.reflected(
            Self.packet(ipProtocol: 6, source: Self.device, destination: Self.target, dstPort: 62078)))
        // ICMP to the target.
        XCTAssertNil(LoopbackReflector.reflected(
            Self.packet(ipProtocol: 1, source: Self.device, destination: Self.target)))
    }

    func testDoesNotReflectMalformedOrIPv6() {
        // Too short for an IPv4 header.
        XCTAssertNil(LoopbackReflector.reflected(Data([0x45, 0x00, 0x00])))
        // IPv6 (version nibble 6): a 40-byte header, the target in the low 4 bytes of the destination.
        var v6 = [UInt8](repeating: 0, count: 40)
        v6[0] = 0x60
        v6[6] = 6 // next header TCP
        v6[36] = 10; v6[37] = 7; v6[38] = 0; v6[39] = 1
        XCTAssertNil(LoopbackReflector.reflected(Data(v6 + [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])))
        // A bad header length (IHL < 5).
        var badIHL = [UInt8](Self.packet(ipProtocol: 6, source: Self.device, destination: Self.target))
        badIHL[0] = 0x44
        XCTAssertNil(LoopbackReflector.reflected(Data(badIHL)))
        // A total-length field past the end of the buffer.
        var longTotal = [UInt8](Self.packet(ipProtocol: 6, source: Self.device, destination: Self.target))
        longTotal[2] = 0xff; longTotal[3] = 0xff
        XCTAssertNil(LoopbackReflector.reflected(Data(longTotal)))
    }

    func testSplitPartitionsAndReflectsInPlace() {
        let reflectable = Self.packet(ipProtocol: 6, source: Self.device, destination: Self.target)
        let udp = Self.packet(ipProtocol: 17, source: Self.device, destination: Self.target)
        let other = Self.packet(ipProtocol: 6, source: Self.device, destination: [1, 1, 1, 1])
        let split = LoopbackReflector.split([reflectable, udp, other])
        XCTAssertEqual(split.reflected.count, 1)
        XCTAssertEqual(split.forward, [udp, other], "non-matching packets are forwarded untouched, in order")
        XCTAssertEqual(Array([UInt8](split.reflected[0])[12..<16]), Self.target)
    }

    func testSplitWithoutMatchesForwardsEverything() {
        let packets = [Self.packet(ipProtocol: 17, source: Self.device, destination: Self.target),
                       Self.packet(ipProtocol: 6, source: Self.device, destination: [1, 1, 1, 1])]
        XCTAssertEqual(LoopbackReflector.split(packets), LoopbackReflector.Split(reflected: [], forward: packets))
    }

    // MARK: Stand-down

    func testStandsDownOnConflicts() throws {
        let unrelated = try XCTUnwrap(LocalNetworkGuard.Prefix("192.168.1.0", length: 24))
        let overlapping = try XCTUnwrap(LocalNetworkGuard.Prefix("10.7.0.0", length: 24))
        // 10.7.0.1 is a real host on the current Wi-Fi.
        XCTAssertTrue(LoopbackReflector.standsDown(onLinkPrefixes: [overlapping], tunnelIPv4Addresses: ["198.18.3.4"]))
        // 10.7.0.1 is the tunnel's own interface or tunnel address.
        XCTAssertTrue(LoopbackReflector.standsDown(onLinkPrefixes: [unrelated],
                                                   tunnelIPv4Addresses: ["198.18.3.4", "10.7.0.1"]))
        // Neither: reflect.
        XCTAssertFalse(LoopbackReflector.standsDown(onLinkPrefixes: [unrelated], tunnelIPv4Addresses: ["198.18.3.4"]))
        XCTAssertFalse(LoopbackReflector.standsDown(onLinkPrefixes: [], tunnelIPv4Addresses: []))
    }

    func testPrefixContains() throws {
        let prefix = try XCTUnwrap(LocalNetworkGuard.Prefix("10.7.0.0", length: 24))
        XCTAssertTrue(prefix.contains([10, 7, 0, 1]))
        XCTAssertTrue(prefix.contains([10, 7, 0, 254]))
        XCTAssertFalse(prefix.contains([10, 7, 1, 1]), "outside the /24")
        XCTAssertFalse(prefix.contains([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), "a different family")
        let host = try XCTUnwrap(LocalNetworkGuard.Prefix("10.7.0.1", length: 32))
        XCTAssertTrue(host.contains([10, 7, 0, 1]))
        XCTAssertFalse(host.contains([10, 7, 0, 2]))
    }

    func testExperimentIDMatchesStartConstant() {
        XCTAssertEqual(LoopbackReflector.experimentID, ExperimentalStart.loopbackReflect)
    }
}
