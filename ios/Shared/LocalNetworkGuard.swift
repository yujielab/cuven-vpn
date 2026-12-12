import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// TunnelCrack's LocalNet attack (Xue et al., USENIX Security 2023, §5.4.2): with
/// includeAllNetworks and excludeLocalNetworks both set, iOS sends traffic to the addresses of the
/// local network outside the tunnel, so a rogue access point that hands out a public prefix as its
/// "LAN" makes traffic to those public addresses leave in the clear. The defense (§6.1.2): exclude
/// only non-routable prefixes. `excludeLocalNetworks` is all-or-nothing and lives in the saved
/// configuration, so the app saves it off (local traffic through the tunnel, as 阻止局域网) while
/// the current Wi-Fi or wired network has any prefix outside RFC 1918, RFC 4193 (ULA) or link-local,
/// and on again once it has none. Cellular interfaces are not judged: they carry no local network to
/// reach, and switching would restart the tunnel at every Wi-Fi/cellular change.
enum LocalNetworkGuard {
    /// One on-link prefix: 4 or 16 address bytes and the prefix length.
    struct Prefix: Equatable, Sendable {
        let address: [UInt8]
        let length: Int

        init(address: [UInt8], length: Int) {
            self.address = address
            self.length = length
        }

        /// From text ("192.168.1.0", "fd00::1") and a prefix length; nil for anything else.
        init?(_ text: String, length: Int) {
            var v4 = in_addr()
            var v6 = in6_addr()
            if inet_pton(AF_INET, text, &v4) == 1 {
                self.address = withUnsafeBytes(of: &v4) { Array($0) }
            } else if inet_pton(AF_INET6, text, &v6) == 1 {
                self.address = withUnsafeBytes(of: &v6) { Array($0) }
            } else {
                return nil
            }
            guard (0...address.count * 8).contains(length) else { return nil }
            self.length = length
        }

        var isIPv6: Bool { address.count == 16 }

        /// Whether `candidate` (of the same address family) lies inside this prefix.
        func contains(_ candidate: [UInt8]) -> Bool {
            guard candidate.count == address.count else { return false }
            return LocalNetworkGuard.matches(candidate, address, bits: length)
        }
    }

    /// What the guard decides for the current network.
    enum Verdict: Equatable, Sendable {
        /// Every judged prefix is non-routable: local network access may stay excluded.
        case allow
        /// Some prefix is routable: local traffic must go through the tunnel.
        case block
        /// No Wi-Fi or wired prefix (cellular only, or none): keep what is saved.
        case unknown
    }

    /// The non-routable ranges: RFC 1918, IPv4 link-local, RFC 4193 (ULA), IPv6 link-local.
    private static let ranges: [Prefix] = [
        Prefix(address: [10, 0, 0, 0], length: 8),
        Prefix(address: [172, 16, 0, 0], length: 12),
        Prefix(address: [192, 168, 0, 0], length: 16),
        Prefix(address: [169, 254, 0, 0], length: 16),
        Prefix(address: [0xfc] + Array(repeating: 0, count: 15), length: 7),
        Prefix(address: [0xfe, 0x80] + Array(repeating: 0, count: 14), length: 10),
    ]

    /// Whether `prefix` lies wholly inside one of the non-routable ranges.
    static func isPrivate(_ prefix: Prefix) -> Bool {
        ranges.contains { range in
            range.address.count == prefix.address.count && prefix.length >= range.length
                && matches(prefix.address, range.address, bits: range.length)
        }
    }

    static func verdict(_ prefixes: [Prefix]) -> Verdict {
        guard !prefixes.isEmpty else { return .unknown }
        return prefixes.allSatisfy(isPrivate) ? .allow : .block
    }

    /// Whether a configuration with `excludeLocalNetworks` set leaves local traffic outside the tunnel
    /// on a network judged `verdict` (only with includeAllNetworks, where the flag has effect).
    static func exposes(includeAllNetworks: Bool, excludeLocalNetworks: Bool, verdict: Verdict) -> Bool {
        includeAllNetworks && excludeLocalNetworks && verdict == .block
    }

    /// The interfaces judged: Wi-Fi and wired ("en…"), never cellular, the tunnel or loopback.
    static func judges(interface name: String) -> Bool {
        name.hasPrefix("en")
    }

    /// The on-link prefixes of the device's Wi-Fi and wired interfaces now (getifaddrs: addresses
    /// and netmasks only, nothing kept).
    static func currentPrefixes() -> [Prefix] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        var prefixes: [Prefix] = []
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let item = entry.pointee
            guard let address = item.ifa_addr, let mask = item.ifa_netmask,
                  (UInt32(item.ifa_flags) & UInt32(IFF_UP)) != 0,
                  judges(interface: String(cString: item.ifa_name)) else { continue }
            switch Int32(address.pointee.sa_family) {
            case AF_INET:
                let bytes = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                    withUnsafeBytes(of: pointer.pointee.sin_addr) { Array($0) }
                }
                let maskBytes = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                    withUnsafeBytes(of: pointer.pointee.sin_addr) { Array($0) }
                }
                prefixes.append(Prefix(address: bytes, length: maskLength(maskBytes)))
            case AF_INET6:
                let bytes = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer in
                    withUnsafeBytes(of: pointer.pointee.sin6_addr) { Array($0) }
                }
                let maskBytes = mask.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer in
                    withUnsafeBytes(of: pointer.pointee.sin6_addr) { Array($0) }
                }
                prefixes.append(Prefix(address: bytes, length: maskLength(maskBytes)))
            default:
                continue
            }
        }
        return prefixes
    }

    static func currentVerdict() -> Verdict { verdict(currentPrefixes()) }

    static func maskLength(_ mask: [UInt8]) -> Int {
        mask.reduce(0) { $0 + $1.nonzeroBitCount }
    }

    private static func matches(_ address: [UInt8], _ range: [UInt8], bits: Int) -> Bool {
        var remaining = bits
        for index in address.indices where remaining > 0 {
            let take = min(8, remaining)
            let mask = UInt8(truncatingIfNeeded: 0xff << (8 - take))
            if address[index] & mask != range[index] & mask { return false }
            remaining -= take
        }
        return true
    }
}
