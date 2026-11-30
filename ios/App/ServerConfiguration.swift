import Foundation

/// The server part of a profile. It comes only from a scanned code or a saved profile; the app
/// has no way to edit it.
struct ServerDetails: Equatable, Sendable {
    let transport: VPNTransport
    let name: String?
    let host: String
    let port: Int
    let serverName: String?
    let certificatePin: String?
    let wireGuard: WireGuardProfile?
    /// Cuven WG over the HTTPS/3 carrier. A CUVEN1 code always requires it.
    let https3: Bool

    var endpoint: String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// The name from the code, or the address when it had none.
    var title: String { name ?? endpoint }

    var protocolTitle: String {
        https3 ? transport.title + " · HTTPS/3" : transport.title
    }

    /// Whether `profile` reaches this server with the same keys, so a saved credential may be
    /// used with it.
    func matches(_ profile: VPNProfile) -> Bool {
        transport == profile.transport && host == profile.host && port == profile.port &&
            serverName == profile.serverName && certificatePin == profile.certificatePin &&
            wireGuard == profile.wireGuard
    }

    /// A profile for this server with default switches. Cuven WG over HTTPS/3 comes from a Cuven
    /// server, so it starts in smart mode, the strictest setting. A new profile from a scan starts
    /// with 始终开启 on.
    func defaultProfile() throws -> VPNProfile {
        try VPNProfile(
            host: host, transport: transport, wireGuard: wireGuard, port: port, serverName: serverName,
            https3Camouflage: https3, smartMode: transport == .cuvenWG && https3,
            certificatePin: certificatePin, name: name, alwaysOn: true
        )
    }
}

extension ServerDetails {
    init(profile: VPNProfile) {
        self.init(
            transport: profile.transport, name: profile.name, host: profile.host, port: profile.port,
            serverName: profile.serverName, certificatePin: profile.certificatePin,
            wireGuard: profile.wireGuard, https3: profile.https3Camouflage
        )
    }
}

/// A configuration read from a QR code: the server and the secret that goes to the keychain.
struct ScannedConfiguration {
    let server: ServerDetails
    /// The HY2 credential, or the encoded `WireGuardCredential`.
    let credential: String

    /// Accepts a `CUVEN1:` payload or a `hysteria2://` / `hy2://` link. Whitespace around the
    /// text, which some QR generators add, is ignored. Errors never contain the text.
    static func parse(_ text: String) throws -> ScannedConfiguration {
        let code = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if code.utf8.starts(with: CuvenPayload.prefix.utf8) {
            let payload = try CuvenPayload.decode(code)
            let server = ServerDetails(
                transport: .cuvenWG, name: payload.name, host: payload.host, port: payload.port,
                serverName: payload.serverName, certificatePin: payload.certificatePin,
                wireGuard: WireGuardProfile(
                    tunnelAddresses: payload.tunnelAddresses, peerPublicKey: payload.peerPublicKey
                ),
                https3: true
            )
            let credential = try WireGuardCredential(
                privateKey: payload.privateKey, relayKey: payload.relayKey, presharedKey: payload.presharedKey
            ).encoded()
            _ = try server.defaultProfile()
            return ScannedConfiguration(server: server, credential: credential)
        }
        let scheme = code.prefix(while: { $0 != ":" }).lowercased()
        if scheme == "hysteria2" || scheme == "hy2" {
            let result = try VPNProfile.importURI(code)
            return ScannedConfiguration(server: ServerDetails(profile: result.profile), credential: result.credential)
        }
        throw CuvenPayloadError.notCuven
    }
}

extension VPNProfile {
    /// This profile's server with the switches of `settings`, the primary profile. Requirements
    /// of the server's own code, such as the HTTPS/3 carrier and the certificate pin, stay. A
    /// switch that only one protocol has keeps this profile's value when `settings` is the other
    /// protocol.
    func withSwitches(of settings: VPNProfile) throws -> VPNProfile {
        let sameProtocol = settings.transport == transport
        return try VPNProfile(
            host: host, transport: transport, wireGuard: wireGuard, port: port, serverName: serverName,
            customDNSServers: settings.customDNSServers, useCustomDNS: settings.useCustomDNS,
            autoConnect: settings.autoConnect,
            requirePostQuantum: sameProtocol ? settings.requirePostQuantum : requirePostQuantum,
            blockLAN: settings.blockLAN, preventBypass: settings.preventBypass,
            highSecurity: settings.highSecurity, https3Camouflage: https3Camouflage,
            encryptedDNS: settings.encryptedDNS, smartMode: settings.smartMode,
            certificatePin: certificatePin,
            experimentalShaping: sameProtocol ? settings.experimentalShaping : experimentalShaping,
            name: name, alwaysOn: settings.alwaysOn
        )
    }
}

/// The DNS fields of a profile.
struct DNSValues: Equatable, Sendable {
    /// Plain DNS servers, used outside the strict modes.
    let servers: [String]
    let useCustom: Bool
    /// The HTTPS resolver of the strict modes; nil selects Cloudflare.
    let encrypted: EncryptedDNSProfile?

    init(servers: [String], useCustom: Bool, encrypted: EncryptedDNSProfile?) {
        self.servers = servers
        self.useCustom = useCustom
        self.encrypted = encrypted
    }

    init(profile: VPNProfile) {
        self.init(servers: profile.customDNSServers, useCustom: profile.useCustomDNS, encrypted: profile.encryptedDNS)
    }
}

/// Public resolvers to choose from instead of typing addresses. Outside the strict modes the
/// tunnel sends plain DNS to the preset's servers; in high-security and smart mode it uses the
/// preset's HTTPS resolver, as before.
enum DNSPreset: String, CaseIterable, Identifiable, Sendable {
    case cloudflare
    case quad9
    case google

    var id: Self { self }

    var title: String {
        switch self {
        case .cloudflare: "Cloudflare"
        case .quad9: "Quad9"
        case .google: "Google"
        }
    }

    /// Cloudflare is stored as the defaults, so every profile saved before presets existed and
    /// without custom DNS still reads as Cloudflare.
    var values: DNSValues {
        switch self {
        case .cloudflare:
            return DNSValues(servers: VPNProfile.defaultDNSServers, useCustom: false, encrypted: nil)
        case .quad9:
            return DNSValues(
                servers: ["9.9.9.9", "2620:fe::fe"], useCustom: true,
                encrypted: Self.resolver(
                    "https://dns.quad9.net/dns-query",
                    ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]
                )
            )
        case .google:
            return DNSValues(
                servers: ["8.8.8.8", "2001:4860:4860::8888"], useCustom: true,
                encrypted: Self.resolver(
                    "https://dns.google/dns-query",
                    ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"]
                )
            )
        }
    }

    /// The preset whose values a profile carries, or nil for DNS settings saved by an earlier
    /// version that match no preset.
    init?(profile: VPNProfile) {
        let saved = DNSValues(profile: profile)
        guard let preset = Self.allCases.first(where: { candidate in
            let values = candidate.values
            if !values.useCustom { return !saved.useCustom && saved.encrypted == nil }
            return saved == values
        }) else { return nil }
        self = preset
    }

    private static func resolver(_ url: String, _ servers: [String]) -> EncryptedDNSProfile? {
        URL(string: url).map { EncryptedDNSProfile(url: $0, bootstrapServers: servers) }
    }
}
