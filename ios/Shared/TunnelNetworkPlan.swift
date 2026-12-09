import Foundation

struct TunnelNetworkPlan {
    struct Address: Equatable {
        let host: String
        let prefix: Int

        var ipv4Mask: String {
            let mask = UInt32.max << (32 - prefix)
            return [24, 16, 8, 0].map { String(UInt8(truncatingIfNeeded: mask >> $0)) }.joined(separator: ".")
        }
    }

    static let cloudflareDNSOverHTTPS = "https://cloudflare-dns.com/dns-query"
    static let cloudflareDNSServers = ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]

    /// Tunnel addresses of the IP families the tunnel carries.
    let ipv4: Address?
    let ipv6: Address?
    /// Interface addresses. A family without a tunnel address gets a placeholder so both default
    /// routes stay in the tunnel. Placeholders are random for every plan, so a fixed address does
    /// not identify Cuven.
    let interfaceIPv4: Address
    let interfaceIPv6: Address
    let dnsServers: [String]
    let dnsOverHTTPSURL: URL?

    init(profile: VPNProfile) throws {
        var generator = SystemRandomNumberGenerator()
        try self.init(profile: profile, using: &generator)
    }

    init<Generator: RandomNumberGenerator>(profile: VPNProfile, using generator: inout Generator) throws {
        let randomIPv4 = Self.randomPlaceholderIPv4(using: &generator)
        let randomIPv6 = Self.randomPlaceholderIPv6(using: &generator)
        if let wireGuard = profile.wireGuard {
            var ipv4: Address?
            var ipv6: Address?
            for cidr in wireGuard.tunnelAddresses {
                let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
                guard parts.count == 2, let prefix = Int(parts[1]) else { throw ProfileError.wireGuard }
                let address = Address(host: String(parts[0]), prefix: prefix)
                if address.host.contains(":") {
                    ipv6 = address
                } else {
                    ipv4 = address
                }
            }
            self.ipv4 = ipv4
            self.ipv6 = ipv6
        } else {
            ipv4 = randomIPv4
            ipv6 = randomIPv6
        }
        interfaceIPv4 = ipv4 ?? randomIPv4
        interfaceIPv6 = ipv6 ?? randomIPv6
        let hasIPv4 = ipv4 != nil
        let hasIPv6 = ipv6 != nil
        let servers: [String]
        if profile.tunnelStrict {
            if let resolver = profile.encryptedDNS {
                dnsOverHTTPSURL = resolver.url
                servers = resolver.bootstrapServers
            } else {
                guard let url = URL(string: Self.cloudflareDNSOverHTTPS) else { throw ProfileError.dns }
                dnsOverHTTPSURL = url
                servers = Self.cloudflareDNSServers
            }
        } else {
            dnsOverHTTPSURL = nil
            servers = profile.dnsServers
        }
        dnsServers = servers.filter { server in
            server.contains(":") ? hasIPv6 : hasIPv4
        }
        guard !dnsServers.isEmpty else { throw ProfileError.dns }
    }

    /// A random host in 198.18.0.0/16, avoiding .0 and .255 in the last octet. 198.19.0.0/16 is kept
    /// for the 例外网络 layer's synthetic resolver and addresses.
    static func randomPlaceholderIPv4<Generator: RandomNumberGenerator>(using generator: inout Generator) -> Address {
        let middle = UInt32.random(in: 0..<256, using: &generator)
        let last = UInt32.random(in: 1...254, using: &generator)
        let value = (UInt32(198) << 24) | (UInt32(18) << 16) | (middle << 8) | last
        let host = [24, 16, 8, 0].map { String(UInt8(truncatingIfNeeded: value >> $0)) }.joined(separator: ".")
        return Address(host: host, prefix: 32)
    }

    /// A random host in a random /48 of the unique local range fd00::/8.
    static func randomPlaceholderIPv6<Generator: RandomNumberGenerator>(using generator: inout Generator) -> Address {
        var groups: [UInt16] = []
        for _ in 0..<8 {
            groups.append(UInt16(truncatingIfNeeded: generator.next()))
        }
        groups[0] = 0xfd00 | (groups[0] & 0x00ff)
        if groups[4...].allSatisfy({ $0 == 0 }) { groups[7] = 1 }
        return Address(host: groups.map { String($0, radix: 16) }.joined(separator: ":"), prefix: 128)
    }
}
