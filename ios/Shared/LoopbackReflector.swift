import Foundation

/// 本机回环（模拟定位）, the 实验性功能 switch `loopback-reflect` (core/mobile/experimental_loopback.go).
///
/// A location-simulation tool (wloc, CatLoc and the like) reaches this device's own developer services — remote
/// pairing, RSD, the DVT location service — by connecting to `10.7.0.1`, the LocalDevVPN/StosVPN convention the
/// `idevice` clients dial, and relying on a "loopback VPN" to bounce that connection back into the device. iOS allows
/// one VPN at a time, so while Cuven is connected that loopback has to be Cuven's: this reflects the device's own TCP
/// packets to `10.7.0.1` straight back, their IPv4 source and destination swapped, so the connection closes inside the
/// device and never reaches the relay. See docs/research/location-simulation.md.
///
/// This is pure (Foundation only) so the Linux XCTests run it (Tests/LoopbackReflectorTests.swift). The provider holds
/// the per-session gate (`standsDown`, off by default) and calls `split` in its read loop
/// (ios/Tunnel/PacketTunnelProvider.swift).
///
/// Narrower than those tools, which reflect every packet of a loopback-only tunnel: Cuven's tunnel carries all of the
/// device's traffic, so only TCP to `10.7.0.1` is reflected, and never the lockdown service port. The remote-pairing
/// location path is TCP and does not use that port, so the narrowing does not break it.
enum LoopbackReflector {
    /// The loopback peer address the `idevice` clients dial (LocalDevVPN/StosVPN convention).
    static let targetIPv4Text = "10.7.0.1"
    static let targetIPv4: [UInt8] = [10, 7, 0, 1]
    /// lockdownd (usbmux over TCP). Never reflected: the remote-pairing location path does not use it, and it is the
    /// most sensitive legacy service to leave reachable.
    static let blockedPort: UInt16 = 62078
    /// The 实验性功能 id (core/mobile/experimental_loopback.go); see `ExperimentalStart.loopbackReflect`.
    static let experimentID = "loopback-reflect"

    /// A batch partitioned into the packets reflected back to the device and the rest, which go on to the tunnel as
    /// before. Reflected packets are all IPv4, so the caller writes them back with `AF_INET`.
    struct Split: Equatable {
        var reflected: [Data]
        var forward: [Data]
    }

    /// Splits `packets`: each one that `reflected(_:)` claims goes to `reflected` (already swapped), the rest to
    /// `forward` in order. The caller gates this with the session's `loopbackReflect` flag.
    static func split(_ packets: [Data]) -> Split {
        var result = Split(reflected: [], forward: [])
        for packet in packets {
            if let bounced = reflected(packet) {
                result.reflected.append(bounced)
            } else {
                result.forward.append(packet)
            }
        }
        return result
    }

    /// The reflected copy of `packet` when it is a TCP/IPv4 packet to `10.7.0.1` on a port other than `blockedPort`,
    /// with its IPv4 source and destination addresses swapped; nil for anything else, which the caller forwards
    /// unchanged. Swapping bytes 12…15 with 16…19 leaves both the IPv4 header checksum and the TCP checksum valid,
    /// because each is a one's-complement sum over the same 16-bit words (the TCP pseudo-header holds both addresses),
    /// and the ports are untouched.
    static func reflected(_ packet: Data) -> Data? {
        let bytes = [UInt8](packet)
        guard isReflectable(bytes) else { return nil }
        var out = packet
        out.withUnsafeMutableBytes { raw in
            for offset in 0..<4 {
                let source = raw[12 + offset]
                raw[12 + offset] = raw[16 + offset]
                raw[16 + offset] = source
            }
        }
        return out
    }

    /// Whether `bytes` is a TCP/IPv4 packet to `targetIPv4` whose destination port is not `blockedPort`.
    static func isReflectable(_ bytes: [UInt8]) -> Bool {
        // IPv4 with a well-formed header.
        guard bytes.count >= 20, bytes[0] >> 4 == 4 else { return false }
        let headerLength = Int(bytes[0] & 0x0f) * 4
        guard headerLength >= 20, bytes.count >= headerLength else { return false }
        // The total-length field must fit inside the buffer (NEPacketTunnelFlow gives one IP packet per Data).
        let totalLength = Int(bytes[2]) << 8 | Int(bytes[3])
        guard totalLength >= headerLength, totalLength <= bytes.count else { return false }
        // TCP (protocol 6), to 10.7.0.1.
        guard bytes[9] == 6, Array(bytes[16..<20]) == targetIPv4 else { return false }
        // Read the TCP destination port (service port on 10.7.0.1); exclude the lockdown service.
        guard bytes.count >= headerLength + 4 else { return false }
        let destinationPort = UInt16(bytes[headerLength + 2]) << 8 | UInt16(bytes[headerLength + 3])
        return destinationPort != blockedPort
    }

    /// Whether reflection must stand down for this session: `10.7.0.1` is reachable as a real host on a Wi-Fi or wired
    /// network the device is on (so the user may mean the real host), or it is the tunnel's own interface or tunnel
    /// address (so reflecting it would clash with the tunnel itself). Computed once at session start from
    /// `LocalNetworkGuard.currentPrefixes()` and the plan's IPv4 addresses.
    static func standsDown(onLinkPrefixes: [LocalNetworkGuard.Prefix], tunnelIPv4Addresses: [String]) -> Bool {
        if onLinkPrefixes.contains(where: { $0.address.count == 4 && $0.contains(targetIPv4) }) {
            return true
        }
        return tunnelIPv4Addresses.contains { LocalNetworkGuard.Prefix($0, length: 32)?.address == targetIPv4 }
    }
}
