import Foundation

/// The server part of a profile. It comes only from a scanned code or a saved profile; the app
/// has no way to edit it.
struct ServerDetails: Equatable, Sendable {
    let transport: VPNTransport
    let name: String?
    let host: String
    /// Up to two additional numeric relay addresses (the code's "ha"); empty without them. Defaulted so existing
    /// construction sites are unchanged.
    var altHosts: [String] = []
    let port: Int
    let serverName: String?
    let certificatePin: String?
    let wireGuard: WireGuardProfile?
    /// Cuven Solomon over the HTTPS/3 carrier. A CUVEN1 code always requires it.
    let https3: Bool
    /// Cuven Rome: the link's secret-free summary. Its `host` is `VPNProfile.romeHost`.
    var rome: RomeSummary? = nil

    /// The address to show: host and port, or for Cuven Rome the number of entrances and the port
    /// (the app never learns Rome's addresses).
    var endpoint: String {
        if let rome, wireGuard == nil { return "\(rome.entrances) 个入口 · 端口 \(port)" }
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// The name from the code, or the address when it had none.
    var title: String { name ?? endpoint }

    /// Both Cuven Solomon and Cuven Rome (a 2-in-1 code): the 协议 picker switches between them.
    var hasBothProtocols: Bool { wireGuard != nil && rome != nil }

    /// 「Cuven Solomon · HTTPS/3」, 「Cuven Solomon · UDP（旧版）」, 「Cuven Rome」 or 「Hysteria 2」.
    var protocolTitle: String {
        switch transport {
        case .cuvenWG: https3 ? transport.title + " · HTTPS/3" : transport.title + " · UDP（旧版）"
        case .hy2, .rome: transport.title
        }
    }

    /// Whether `profile` reaches this server with the same keys, so a saved credential may be
    /// used with it.
    func matches(_ profile: VPNProfile) -> Bool {
        transport == profile.transport && host == profile.host && port == profile.port &&
            serverName == profile.serverName && certificatePin == profile.certificatePin &&
            wireGuard == profile.wireGuard && rome == profile.rome
    }

    /// A profile for this server with default switches. Cuven WG over HTTPS/3 comes from a Cuven
    /// server, so it starts in smart mode, the strictest setting. A new profile from a scan starts
    /// with 始终开启 on.
    func defaultProfile() throws -> VPNProfile {
        try VPNProfile(
            host: host, altHosts: altHosts, transport: transport, wireGuard: wireGuard, rome: rome, port: port,
            serverName: serverName,
            https3Camouflage: https3, smartMode: transport == .cuvenWG && https3 && !hasBothProtocols,
            certificatePin: certificatePin, name: name, alwaysOn: true
        )
    }
}

// Display helpers for server cards and rows. None of them reads a secret: the endpoint,
// certificate fingerprint and tunnel addresses are not secrets.
extension ServerDetails {
    /// The name from the code, or a placeholder.
    var displayName: String { name ?? "未命名服务器" }

    /// SF Symbol of the protocol: 「lock.shield」 for Cuven Solomon, 「building.columns」 for Cuven
    /// Rome, 「bolt.horizontal」 for HY2.
    var iconName: String {
        switch transport {
        case .cuvenWG: "lock.shield"
        case .rome: "building.columns"
        case .hy2: "bolt.horizontal"
        }
    }

    /// How the server is authenticated, for a chip: 「证书指纹」 when pinned, else the TLS
    /// server name or host.
    var certificateTitle: String {
        if let rome, wireGuard == nil { return rome.pinned ? "证书指纹" : rome.authenticationTitle }
        return certificatePin != nil ? "证书指纹" : (serverName ?? host)
    }

    /// The pinned SHA-256 fingerprint in groups of 8 hex digits, or the domain the certificate
    /// is checked against. For Cuven Rome the pin stays in the link: the server name, and whether
    /// a pin is checked.
    var certificateDetail: String {
        if let rome, wireGuard == nil {
            guard let sni = rome.sni else { return rome.authenticationTitle }
            return rome.pinned ? sni + "（并校验证书指纹）" : sni
        }
        guard let certificatePin else { return serverName ?? host }
        var groups: [String] = []
        var rest = Substring(certificatePin)
        while !rest.isEmpty {
            groups.append(String(rest.prefix(8)))
            rest = rest.dropFirst(8)
        }
        return groups.joined(separator: " ")
    }

    /// Cuven Solomon tunnel addresses, one per line; nil for HY2.
    var tunnelAddressesText: String? {
        guard let addresses = wireGuard?.tunnelAddresses, !addresses.isEmpty else { return nil }
        return addresses.joined(separator: "\n")
    }

    /// The port as text, without grouping separators.
    var portText: String { String(port) }
}

extension ServerDetails {
    init(profile: VPNProfile) {
        self.init(
            transport: profile.transport, name: profile.name, host: profile.host, altHosts: profile.altHosts,
            port: profile.port,
            serverName: profile.serverName, certificatePin: profile.certificatePin,
            wireGuard: profile.wireGuard, https3: profile.https3Camouflage, rome: profile.rome
        )
    }
}

/// A configuration read from a QR code: the server and the secret that goes to the keychain.
struct ScannedConfiguration {
    let server: ServerDetails
    /// The HY2 credential, or the encoded `WireGuardCredential`.
    let credential: String

    /// Accepts a `CUVEN1:` payload. A `hysteria2://` / `hy2://` link is refused with
    /// `ProfileError.hysteriaRemoved`. Whitespace around the text, which some QR generators add,
    /// is ignored. Errors never contain the text.
    static func parse(_ text: String) throws -> ScannedConfiguration {
        let code = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if code.utf8.starts(with: CuvenPayload.prefix.utf8) {
            return try ScannedConfiguration(payload: CuvenPayload.decode(code))
        }
        return try parseLink(code)
    }
}

// In an extension, so the memberwise initializer stays.
extension ScannedConfiguration {
    /// The profile a `wg` code describes.
    /// A `wg` code; a 2-in-1 code also carries the server's ROME1: link (`romeLink`), which the core
    /// summarizes: one server with both protocols, Solomon in use. The link joins the Solomon keys in
    /// the one keychain credential.
    init(payload: CuvenPayload, summarize: (String) throws -> String = RomeLink.coreSummary) throws {
        let rome = try payload.romeLink.map { try RomeLink.decode($0, summarize: summarize).summary }
        let server = ServerDetails(
            transport: .cuvenWG, name: payload.name, host: payload.host, altHosts: payload.altHosts,
            port: payload.port,
            serverName: payload.serverName, certificatePin: payload.certificatePin,
            wireGuard: WireGuardProfile(
                tunnelAddresses: payload.tunnelAddresses, peerPublicKey: payload.peerPublicKey
            ),
            https3: true, rome: rome
        )
        let credential = try WireGuardCredential(
            privateKey: payload.privateKey, relayKey: payload.relayKey, presharedKey: payload.presharedKey,
            romeLink: payload.romeLink
        ).encoded()
        _ = try server.defaultProfile()
        self.init(server: server, credential: credential)
    }

    /// A Cuven Rome `ROME1:` link: the core's summary describes the server, and the whole link is
    /// the credential. Any failure is `ProfileError.rome`, which never contains the link.
    init(romeLink code: String, summarize: (String) throws -> String = RomeLink.coreSummary) throws {
        let link = try RomeLink.decode(code, summarize: summarize)
        let server = ServerDetails(
            transport: .rome, name: link.name, host: VPNProfile.romeHost, port: link.port,
            serverName: nil, certificatePin: nil, wireGuard: nil, https3: false, rome: link.summary
        )
        _ = try server.defaultProfile()
        self.init(server: server, credential: code)
    }

    /// A code that is not `CUVEN1:`, already trimmed: a Cuven Rome `ROME1:` link; Hysteria 2 links
    /// are named (no longer supported); anything else is not a Cuven code.
    fileprivate static func parseLink(_ code: String) throws -> ScannedConfiguration {
        if code.utf8.starts(with: RomeLink.prefix.utf8) {
            return try ScannedConfiguration(romeLink: code)
        }
        let scheme = code.prefix(while: { $0 != ":" }).lowercased()
        if scheme == "hysteria2" || scheme == "hy2" {
            throw ProfileError.hysteriaRemoved
        }
        throw CuvenPayloadError.notCuven
    }
}

/// What a scan produced.
enum ScannedCode {
    /// A `wg` code, as `ScannedConfiguration.parse` reads it.
    case configuration(ScannedConfiguration)
    /// A multi-device code: the device registers itself before anything can be saved.
    case multiDevice(MultiDeviceCode)

    /// Trims whitespace as `ScannedConfiguration.parse` does; `CUVEN1:` texts of either kind via
    /// `CuvenPayload.decodeAny`; an HY2 link is refused (`ProfileError.hysteriaRemoved`). Errors
    /// never contain the text.
    static func parse(_ text: String) throws -> ScannedCode {
        let code = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard code.utf8.starts(with: CuvenPayload.prefix.utf8) else {
            return .configuration(try ScannedConfiguration.parseLink(code))
        }
        switch try CuvenPayload.decodeAny(code) {
        case .wireGuard(let payload): return .configuration(try ScannedConfiguration(payload: payload))
        case .multiDevice(let multiDevice): return .multiDevice(multiDevice)
        }
    }
}

extension VPNProfile {
    /// This profile's server with the switches of `settings`, the primary profile. Requirements
    /// of the server's own code, such as the HTTPS/3 carrier and the certificate pin, stay. A
    /// switch that only one protocol has keeps this profile's value when `settings` is the other
    /// protocol. The obfuscation level applies to both protocols, so the alternate inherits it; the
    /// transport preference exists only for Cuven Solomon over HTTPS/3.
    func withSwitches(of settings: VPNProfile) throws -> VPNProfile {
        let sameProtocol = settings.transport == transport
        return try VPNProfile(
            host: host, altHosts: altHosts, transport: transport, wireGuard: wireGuard, rome: rome, port: port,
            serverName: serverName,
            customDNSServers: settings.customDNSServers, useCustomDNS: settings.useCustomDNS,
            autoConnect: settings.autoConnect,
            requirePostQuantum: sameProtocol ? settings.requirePostQuantum : requirePostQuantum,
            blockLAN: settings.blockLAN, preventBypass: settings.preventBypass,
            highSecurity: settings.highSecurity, https3Camouflage: https3Camouflage,
            encryptedDNS: settings.encryptedDNS, smartMode: settings.smartMode,
            certificatePin: certificatePin,
            experimentalShaping: sameProtocol ? settings.experimentalShaping : experimentalShaping,
            name: name, alwaysOn: settings.alwaysOn, obfuscationLevel: settings.obfuscationLevel,
            transportPreference: sameProtocol ? settings.transportPreference : transportPreference,
            experiments: settings.experiments, trackerBlocking: settings.trackerBlocking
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
