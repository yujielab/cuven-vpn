import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

enum TunnelConfiguration {
    /// Bundle identifier of the packet tunnel extension embedded in the app. It is read from the
    /// app bundle at run time, so a copy re-signed with other identifiers keeps working. Only the
    /// app uses it.
    static let providerBundleIdentifier: String = discoveredProviderBundleIdentifier
        ?? (Bundle.main.bundleIdentifier ?? "dev.cuven.vpn") + ".tunnel"
    /// The extension's identifier as found in `PlugIns`; nil when `providerBundleIdentifier` is the
    /// fallback (the app's identifier + ".tunnel"). The 诊断 page shows which one is in use.
    static let discoveredProviderBundleIdentifier: String? = packetTunnelIdentifier(in: .main)
    /// The keychain access group the app and the tunnel share, without the signing team's prefix.
    /// project.yml declares it as `$(AppIdentifierPrefix)dev.cuven.vpn.shared`; see
    /// `KeychainCredential` for how the full group is found after re-signing.
    static let sharedKeychainGroup = "dev.cuven.vpn.shared"
    static let profileKey = "Profile"
    static let credentialKey = "Credential"
    static let automaticFallbackKey = "AutomaticFallback"
    static let alternateProfileKey = "AlternateProfile"
    static let alternateCredentialKey = "AlternateCredential"
    /// Error domain of the failures the tunnel reports to the system, which the app reads back
    /// with `fetchLastDisconnectError`.
    static let tunnelErrorDomain = "dev.cuven.vpn.tunnel"
    static let mtu = 1280

    /// Returns the bundle identifier of the first packet tunnel extension in the app's PlugIns
    /// folder, or nil when there is none.
    static func packetTunnelIdentifier(in app: Bundle) -> String? {
        packetTunnelBundle(in: app)?.bundleIdentifier
    }

    /// The first packet tunnel extension with a bundle identifier in the app's PlugIns folder, in
    /// name order, or nil when there is none. The 诊断 page reads its signature from it.
    static func packetTunnelBundle(in app: Bundle) -> Bundle? {
        guard let plugIns = app.builtInPlugInsURL,
              let contents = try? FileManager.default.contentsOfDirectory(
                  at: plugIns, includingPropertiesForKeys: nil
              ) else { return nil }
        for url in contents.sorted(by: { $0.lastPathComponent < $1.lastPathComponent })
        where url.pathExtension == "appex" {
            guard let bundle = Bundle(url: url),
                  let info = bundle.object(forInfoDictionaryKey: "NSExtension") as? [String: Any],
                  (info["NSExtensionPointIdentifier"] as? String) == "com.apple.networkextension.packet-tunnel",
                  bundle.bundleIdentifier != nil
            else { continue }
            return bundle
        }
        return nil
    }
}

struct VPNProfile: Codable, Sendable, Equatable {
    let transport: VPNTransport
    let wireGuard: WireGuardProfile?
    /// Cuven Rome: the link's secret-free summary. The link itself (seed, addresses) is the
    /// credential in the keychain; `host` is `romeHost`.
    let rome: RomeSummary?
    let host: String
    /// Up to two additional numeric relay addresses (the code's "ha" field) the core races alongside `host` in
    /// every mode, for multi-address IP-block recovery. Numeric, so 高安全/智能 accept them like `host`. Empty by
    /// default; stored unbracketed like `host`.
    let altHosts: [String]
    let port: Int
    let serverName: String?
    let customDNSServers: [String]
    let useCustomDNS: Bool
    let autoConnect: AutoConnect
    let requirePostQuantum: Bool
    let blockLAN: Bool
    let preventBypass: Bool
    let https3Camouflage: Bool
    let encryptedDNS: EncryptedDNSProfile?
    /// Lowercase hex SHA-256 of the server's leaf certificate (DER). When set, the core
    /// authenticates the server by this pin alone, without the CA chain or the host name, so a
    /// self-signed certificate on a bare IP works. Used by HY2 and by the Cuven WG HTTPS/3 carrier.
    let certificatePin: String?
    /// Display name from the scanned code, if it had one.
    let name: String?
    /// 始终开启: iOS connects on demand on every network, and all-network routing is forced so
    /// iOS blocks traffic while the tunnel reconnects. Profiles saved before this switch existed
    /// load with it off.
    let alwaysOn: Bool
    /// Cuven Solomon's and Cuven Rome's own settings (模式, 混淆强度, 传输方式), one page each in 设置. A
    /// profile saved before the pages were separate loads with its single values in both. Rome never
    /// has 智能 (ROME-CLIENT §9).
    let solomonSettings: ProtocolSettings
    let romeSettings: ProtocolSettings
    /// 追踪器拦截 (DESIGN13 C3–C6). Profiles saved before this switch load with the default of D-11:
    /// on where 防止应用绕过 VPN is in force, off otherwise (until device gate G1 has run).
    let trackerBlocking: Bool
    /// Which default 阻止局域网访问 started from. 1: local network allowed by default (saved before
    /// TunnelCrack LocalNet's fix, read for a profile without the key). 2: blocked by default, so a
    /// saved `blockLAN` of false is the user's choice. `migratingLocalNetworkDefault` moves a version 1
    /// profile that allowed the local network to the new default.
    let localNetworkDefault: Int

    var dnsServers: [String] { useCustomDNS ? customDNSServers : Self.defaultDNSServers }

    /// TCP is the carrier the user chose (Cuven Solomon with 传输方式 优先 TCP), not a fallback.
    var prefersTCPCarrier: Bool { transport == .cuvenWG && transportPreference == .preferTCP }

    /// The settings of the protocol in use.
    var settings: ProtocolSettings { transport == .rome ? romeSettings : solomonSettings }
    var smartMode: Bool { settings.smartMode }
    var highSecurity: Bool { settings.highSecurity }
    var obfuscationLevel: ObfuscationLevel { settings.obfuscationLevel }
    var transportPreference: TransportPreference { settings.transportPreference }

    /// The code carries Cuven Solomon (it always does, but a Cuven Rome–only code).
    var carriesSolomon: Bool { transport == .hy2 || wireGuard != nil }
    var carriesRome: Bool { rome != nil }

    /// High-security and smart mode share one policy: numeric server IP, HTTPS DNS, all-network
    /// routing with LAN blocking, and the strict packet policy in the core. This is the protocol in use.
    var strict: Bool { settings.strict }
    /// What the whole tunnel does for a strict mode: LAN blocking, 防止应用绕过 VPN and HTTPS DNS follow
    /// the stricter of the two protocol pages, since iOS has one setting for each.
    var tunnelStrict: Bool {
        (carriesSolomon && solomonSettings.strict) || (carriesRome && romeSettings.strict)
    }
    var blocksLAN: Bool { blockLAN || tunnelStrict }
    /// Always-on also forces all-network routing, so iOS blocks traffic instead of sending it
    /// directly while the tunnel reconnects.
    var preventsBypass: Bool { preventBypass || tunnelStrict || alwaysOn }
    /// Whether iOS starts this profile on demand.
    var connectsOnDemand: Bool { alwaysOn || autoConnect != .off }

    static let defaultDNSServers = ["1.1.1.1", "2606:4700:4700::1111"]

    /// The `host` of every Cuven Rome profile: the reserved `.invalid` name, which never resolves.
    /// The link's real entrances stay in the keychain credential and the core.
    static let romeHost = "rome.invalid"

    init(
        host: String,
        altHosts: [String] = [],
        transport: VPNTransport = .cuvenWG,
        wireGuard: WireGuardProfile? = nil,
        rome: RomeSummary? = nil,
        port: Int = 443,
        serverName: String? = nil,
        customDNSServers: [String] = Self.defaultDNSServers,
        useCustomDNS: Bool = false,
        autoConnect: AutoConnect = .off,
        requirePostQuantum: Bool = false,
        blockLAN: Bool = true,
        preventBypass: Bool = true,
        highSecurity: Bool = false,
        https3Camouflage: Bool = false,
        encryptedDNS: EncryptedDNSProfile? = nil,
        smartMode: Bool = false,
        certificatePin: String? = nil,
        name: String? = nil,
        alwaysOn: Bool = false,
        obfuscationLevel: ObfuscationLevel = .balanced,
        transportPreference: TransportPreference = .auto,
        trackerBlocking: Bool? = nil,
        localNetworkDefault: Int = VPNProfile.currentLocalNetworkDefault,
        solomonSettings: ProtocolSettings? = nil,
        romeSettings: ProtocolSettings? = nil
    ) throws {
        let host = Self.unbracket(host.trimmingCharacters(in: .whitespacesAndNewlines))
        let altHosts = altHosts.map { Self.unbracket($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        // A server may carry both protocols (a 2-in-1 code): `transport` is the one in use, and the
        // other stays ready for a switch. A Rome-only server's host is `romeHost`.
        if let rome { _ = try rome.validated() }
        if transport == .rome {
            // The core holds Rome's addresses; the app never sees them (ROME-CLIENT §7). They are always
            // IP addresses (rome.ParseLink refuses a name in "h"), so 高安全模式 needs no lookup check.
            // 智能模式 has no Rome pairing in v1: refused rather than weakened.
            guard rome != nil, wireGuard != nil || host == Self.romeHost else { throw ProfileError.rome }
            if romeSettings?.smartMode ?? smartMode { throw ProfileError.romeSmart }
        }
        // The single values of the older profile and of the callers that set one mode go to both
        // protocols; Cuven Rome never has 智能.
        let flat = ProtocolSettings(smartMode: smartMode, highSecurity: highSecurity,
                                    obfuscationLevel: obfuscationLevel, transportPreference: transportPreference)
        let solomonBlock = solomonSettings ?? flat
        var romeBlock = romeSettings ?? flat
        romeBlock.smartMode = false
        // Cuven Rome races its two carriers itself, and the engine passes it no 混淆强度: both are Cuven
        // Solomon's. An older saved Rome value goes back to the defaults.
        romeBlock.transportPreference = .auto
        romeBlock.obfuscationLevel = .balanced
        let serverName = serverName?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isHost(host), (1...65535).contains(port) else {
            throw ProfileError.endpoint
        }
        if solomonBlock.strict && (wireGuard != nil || transport == .hy2),
           !Self.isIP(host) && host != Self.romeHost {
            throw ProfileError.numericSecurityEndpoint
        }
        // Alternates are always numeric (so they are valid in every mode), at most two, and distinct from the
        // primary host and one another.
        if !altHosts.isEmpty {
            guard altHosts.count <= 2 else { throw ProfileError.endpoint }
            var seen = Set([host])
            for alt in altHosts {
                guard Self.isIP(alt), !seen.contains(alt) else { throw ProfileError.endpoint }
                seen.insert(alt)
            }
        }
        if let serverName, !serverName.isEmpty, !Self.isHost(serverName) {
            throw ProfileError.serverName
        }
        guard !useCustomDNS || (
            !customDNSServers.isEmpty && customDNSServers.count <= 4 && customDNSServers.allSatisfy(Self.isIP)
        ) else {
            throw ProfileError.dns
        }
        if transport == .cuvenWG && wireGuard == nil { throw ProfileError.wireGuard }
        if let name, !Self.isName(name) { throw ProfileError.name }
        self.transport = transport
        self.wireGuard = transport == .hy2 ? nil : wireGuard
        self.rome = transport == .hy2 ? nil : rome
        self.host = host
        self.altHosts = altHosts
        self.port = port
        self.serverName = serverName.flatMap { $0.isEmpty ? nil : $0 }
        self.customDNSServers = useCustomDNS ? customDNSServers : Self.defaultDNSServers
        self.useCustomDNS = useCustomDNS
        self.autoConnect = autoConnect
        self.requirePostQuantum = transport == .hy2 && (requirePostQuantum || solomonBlock.smartMode)
        self.blockLAN = blockLAN
        self.preventBypass = preventBypass
        self.solomonSettings = solomonBlock
        self.romeSettings = romeBlock
        // A Cuven WG code requires the HTTPS/3 carrier, so it stays on in every mode once set;
        // smart mode always uses it.
        // Kept for Solomon while Rome is in use, so switching back finds the code's carrier.
        let https3 = self.wireGuard != nil && (solomonBlock.smartMode || https3Camouflage)
        self.https3Camouflage = https3
        self.encryptedDNS = try encryptedDNS?.validated()
        let pin = try certificatePin.flatMap(Self.normalizedCertificatePin)
        self.certificatePin = (transport == .hy2 || https3) ? pin : nil
        self.name = name
        self.alwaysOn = alwaysOn
        let tunnelStrict = (self.wireGuard != nil || transport == .hy2) && solomonBlock.strict
            || self.rome != nil && romeBlock.strict
        self.trackerBlocking = trackerBlocking ?? (preventBypass || tunnelStrict || alwaysOn)
        self.localNetworkDefault = localNetworkDefault
    }

    var endpoint: String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// The alternates as "host:port" (IPv6 bracketed), joined by newlines, for Engine.setAlternateEndpoints. Empty
    /// when there are no alternates, so the core's default single-endpoint behaviour is unchanged.
    var alternateEndpointsString: String {
        altHosts.map { $0.contains(":") ? "[\($0)]:\(port)" : "\($0):\(port)" }.joined(separator: "\n")
    }

    private enum CodingKeys: String, CodingKey {
        case transport, wireGuard, rome, host, altHosts, port, serverName, customDNSServers, useCustomDNS, autoConnect
        case requirePostQuantum, blockLAN, preventBypass, https3Camouflage, encryptedDNS
        case certificatePin, name, alwaysOn, trackerBlocking, localNetworkDefault
        case solomonSettings, romeSettings
    }

    /// The single values of a profile saved before each protocol had its own page: read only, and
    /// copied into both protocols' settings.
    private enum SingleValueKeys: String, CodingKey {
        case highSecurity, smartMode, obfuscationLevel, transportPreference
    }

    init(from decoder: any Decoder) throws {
        let saved = try decoder.container(keyedBy: CodingKeys.self)
        let single = try decoder.container(keyedBy: SingleValueKeys.self)
        // An absent or unknown level or preference never makes a saved profile unreadable.
        let solomonSaved = try? saved.decodeIfPresent(ProtocolSettings.self, forKey: .solomonSettings)
        let romeSaved = try? saved.decodeIfPresent(ProtocolSettings.self, forKey: .romeSettings)
        let singleValues = ProtocolSettings(
            smartMode: (try? single.decodeIfPresent(Bool.self, forKey: .smartMode)) ?? false,
            highSecurity: (try? single.decodeIfPresent(Bool.self, forKey: .highSecurity)) ?? false,
            obfuscationLevel: (try? single.decodeIfPresent(ObfuscationLevel.self, forKey: .obfuscationLevel)) ?? .balanced,
            transportPreference: (try? single.decodeIfPresent(TransportPreference.self, forKey: .transportPreference)) ?? .auto
        )
        try self.init(
            host: saved.decode(String.self, forKey: .host),
            altHosts: saved.decodeIfPresent([String].self, forKey: .altHosts) ?? [],
            transport: saved.decode(VPNTransport.self, forKey: .transport),
            wireGuard: saved.decodeIfPresent(WireGuardProfile.self, forKey: .wireGuard)?.validated(),
            rome: saved.decodeIfPresent(RomeSummary.self, forKey: .rome),
            port: saved.decode(Int.self, forKey: .port),
            serverName: saved.decodeIfPresent(String.self, forKey: .serverName),
            customDNSServers: saved.decode([String].self, forKey: .customDNSServers),
            useCustomDNS: saved.decode(Bool.self, forKey: .useCustomDNS),
            autoConnect: saved.decode(AutoConnect.self, forKey: .autoConnect),
            requirePostQuantum: saved.decode(Bool.self, forKey: .requirePostQuantum),
            blockLAN: saved.decode(Bool.self, forKey: .blockLAN),
            preventBypass: saved.decode(Bool.self, forKey: .preventBypass),
            https3Camouflage: saved.decodeIfPresent(Bool.self, forKey: .https3Camouflage) ?? false,
            encryptedDNS: saved.decodeIfPresent(EncryptedDNSProfile.self, forKey: .encryptedDNS),
            certificatePin: saved.decodeIfPresent(String.self, forKey: .certificatePin),
            name: saved.decodeIfPresent(String.self, forKey: .name),
            alwaysOn: saved.decodeIfPresent(Bool.self, forKey: .alwaysOn) ?? false,
            trackerBlocking: try? saved.decodeIfPresent(Bool.self, forKey: .trackerBlocking),
            localNetworkDefault: (try? saved.decodeIfPresent(Int.self, forKey: .localNetworkDefault)) ?? 1,
            solomonSettings: solomonSaved ?? singleValues,
            romeSettings: romeSaved.map { var block = $0; block.smartMode = false; return block }
                ?? { var block = singleValues; block.smartMode = false; return block }()
        )
    }

    /// This profile with 始终开启 set to `alwaysOn` and every other field unchanged.
    func withAlwaysOn(_ alwaysOn: Bool) throws -> VPNProfile {
        try VPNProfile(
            host: host, altHosts: altHosts, transport: transport, wireGuard: wireGuard, rome: rome, port: port,
            serverName: serverName,
            customDNSServers: customDNSServers, useCustomDNS: useCustomDNS, autoConnect: autoConnect,
            requirePostQuantum: requirePostQuantum, blockLAN: blockLAN, preventBypass: preventBypass,
            https3Camouflage: https3Camouflage, encryptedDNS: encryptedDNS,
            certificatePin: certificatePin,
            name: name, alwaysOn: alwaysOn,
            trackerBlocking: trackerBlocking,
            localNetworkDefault: localNetworkDefault,
            solomonSettings: solomonSettings, romeSettings: romeSettings
        )
    }

    /// This server with `transport` in use (a protocol switch between the two a 2-in-1 code carries);
    /// every other field unchanged. Throws when the server lacks that protocol.
    func withTransport(_ transport: VPNTransport) throws -> VPNProfile {
        try VPNProfile(
            host: host, altHosts: altHosts, transport: transport, wireGuard: wireGuard, rome: rome, port: port,
            serverName: serverName,
            customDNSServers: customDNSServers, useCustomDNS: useCustomDNS, autoConnect: autoConnect,
            requirePostQuantum: requirePostQuantum, blockLAN: blockLAN, preventBypass: preventBypass,
            https3Camouflage: https3Camouflage, encryptedDNS: encryptedDNS,
            certificatePin: certificatePin,
            name: name, alwaysOn: alwaysOn,
            trackerBlocking: trackerBlocking,
            localNetworkDefault: localNetworkDefault,
            solomonSettings: solomonSettings, romeSettings: romeSettings
        )
    }

    /// Both Cuven Solomon and Cuven Rome are available (a 2-in-1 code).
    var hasBothProtocols: Bool { wireGuard != nil && rome != nil }

    /// 阻止局域网访问's current default (TunnelCrack LocalNet): on.
    static let currentLocalNetworkDefault = 2

    /// A profile saved under the old default that allowed the local network moves to the new one
    /// (blocked); nil when nothing changes. A profile saved under the new default keeps its choice.
    func migratingLocalNetworkDefault() throws -> VPNProfile? {
        guard localNetworkDefault < Self.currentLocalNetworkDefault, !blockLAN else { return nil }
        return try VPNProfile(
            host: host, altHosts: altHosts, transport: transport, wireGuard: wireGuard, rome: rome, port: port,
            serverName: serverName,
            customDNSServers: customDNSServers, useCustomDNS: useCustomDNS, autoConnect: autoConnect,
            requirePostQuantum: requirePostQuantum, blockLAN: true, preventBypass: preventBypass,
            https3Camouflage: https3Camouflage, encryptedDNS: encryptedDNS,
            certificatePin: certificatePin,
            name: name, alwaysOn: alwaysOn,
            trackerBlocking: trackerBlocking,
            solomonSettings: solomonSettings, romeSettings: romeSettings
        )
    }

    static func decode(_ data: Data) throws -> Self {
        try JSONDecoder().decode(Self.self, from: data)
    }

    /// Whether saved profile data still carries a setting that later versions removed. Build
    /// 935c410 stored "blockAppUDP"; the decoder now ignores it, so the app tells the user once.
    static func containsRemovedSettings(_ data: Data) -> Bool {
        guard let fields = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return false }
        return fields["blockAppUDP"] != nil
    }

    /// Whether a tunnel started from this profile may also use `alternate`.
    func allowsFallback(to alternate: VPNProfile) -> Bool {
        Self.allowsFallback(
            transport: transport, smartMode: smartMode, highSecurity: highSecurity,
            requirePostQuantum: requirePostQuantum, to: alternate
        )
    }

    /// Smart mode pairs only with smart mode, so both profiles keep the strictest settings.
    /// High-security and strict post-quantum HY2 stay on their own protocol, and a normal profile
    /// never falls back to a high-security or smart one.
    static func allowsFallback(
        transport: VPNTransport, smartMode: Bool, highSecurity: Bool, requirePostQuantum: Bool,
        to alternate: VPNProfile
    ) -> Bool {
        guard alternate.transport != transport else { return false }
        if smartMode || alternate.smartMode { return smartMode && alternate.smartMode }
        return !highSecurity && !requirePostQuantum && !alternate.highSecurity
    }

    /// Accepts 64 hex digits with optional colons or whitespace. Returns nil for an empty value.
    static func normalizedCertificatePin(_ text: String) throws -> String? {
        let digits = text.filter { $0 != ":" && !$0.isWhitespace }.lowercased()
        guard !digits.isEmpty else { return nil }
        guard digits.utf8.count == 64,
              digits.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw ProfileError.certificatePin
        }
        return digits
    }

    static func validateCredential(_ credential: String) throws {
        let bytes = credential.utf8
        guard !bytes.isEmpty, bytes.count <= 1024,
              bytes.allSatisfy({ $0 >= 0x20 && $0 != 0x7f }),
              credential.first != " ", credential.last != " " else {
            throw ProfileError.credential
        }
    }

    /// A profile name: 1 to 32 characters of A-Z, a-z, 0-9, ".", "_" and "-".
    static func isName(_ name: String) -> Bool {
        (1...32).contains(name.utf8.count) && name.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) ||
                $0 == 46 || $0 == 95 || $0 == 45
        }
    }

    static func unbracket(_ host: String) -> String {
        guard host.hasPrefix("["), host.hasSuffix("]") else { return host }
        return String(host.dropFirst().dropLast())
    }

    static func isIP(_ host: String) -> Bool {
        // Darwin's inet_pton accepts a zone ("fe80::1%en0") and IPv4 parts with leading zeros
        // ("203.0.113.010"); Go's netip.ParseAddr, which the core uses, rejects both.
        guard !host.utf8.contains(0), !host.utf8.contains(37) else { return false }
        let dotted = host.split(separator: ":", omittingEmptySubsequences: false).last ?? Substring(host)
        guard !dotted.contains(".") || dotted.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({
            $0.count <= 1 || $0.first != "0"
        }) else { return false }
        var ipv4 = in_addr()
        var ipv6 = in6_addr()
        return host.withCString {
            inet_pton(AF_INET, $0, &ipv4) == 1 || inet_pton(AF_INET6, $0, &ipv6) == 1
        }
    }

    static func isHost(_ host: String) -> Bool {
        if isIP(host) { return true }
        let name = host.hasSuffix(".") ? String(host.dropLast()) : host
        guard (1...253).contains(name.utf8.count) else { return false }
        return name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                label.utf8.allSatisfy {
                    (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45
                }
        }
    }
}

/// 流量混淆 (SPEC4 §8.1). The core receives `coreValue` through `setObfuscationLevel`.
enum ObfuscationLevel: String, Codable, Sendable, CaseIterable, Identifiable {
    case off, balanced, strong

    var id: Self { self }

    var title: String {
        switch self {
        case .off: "关闭"
        case .balanced: "平衡"
        case .strong: "强"
        }
    }

    var coreValue: Int64 {
        switch self {
        case .off: 0
        case .balanced: 1
        case .strong: 2
        }
    }
}

/// 传输方式 (SPEC8-transport §3): which carrier Cuven Solomon over HTTPS/3 prefers. The core receives
/// `coreValue` through `setTransportPreference`, which orders the carriers it may use; Hysteria 2
/// and raw UDP profiles ignore it.
enum TransportPreference: String, Codable, Sendable, CaseIterable, Identifiable {
    /// HTTPS/3 first; the core measures and moves to TCP 443 only when TCP is clearly faster.
    case auto
    /// TCP 443 first; HTTPS/3 only when TCP cannot connect.
    case preferTCP
    /// HTTPS/3 only; never TCP.
    case https3Only

    var id: Self { self }

    var title: String {
        switch self {
        case .auto: "自动"
        case .preferTCP: "优先 TCP"
        case .https3Only: "仅 HTTPS/3"
        }
    }

    /// One line for the picker.
    var detail: String {
        switch self {
        case .auto: "先用 HTTPS/3；检测到运营商限速或阻断时自动测速，TCP 明显更快才切换。"
        case .preferTCP: "先用 TCP 443，TCP 不通时才用 HTTPS/3。"
        case .https3Only: "从不改用 TCP。"
        }
    }

    var coreValue: Int64 {
        switch self {
        case .auto: 0
        case .preferTCP: 1
        case .https3Only: 2
        }
    }
}

enum VPNTransport: String, Codable, Sendable, CaseIterable, Identifiable {
    case hy2
    case cuvenWG
    case rome

    var id: Self { self }

    var title: String {
        switch self {
        case .hy2: "Hysteria 2"
        case .cuvenWG: "Cuven Solomon"
        case .rome: "Cuven Rome"
        }
    }

    var defaultPort: Int {
        switch self {
        case .hy2, .rome: 443
        case .cuvenWG: 51821
        }
    }
}

/// What the app knows of a Cuven Rome link: the core's secret-free summary (`MobileromeLinkSummary`,
/// core/mobilerome), without the seed, the key ID, the pin's value or the addresses.
struct RomeSummary: Codable, Sendable, Equatable {
    /// The number of entrance addresses.
    let entrances: Int
    /// The TLS server name, or nil when the link authenticates by its pin only.
    let sni: String?
    let pinned: Bool
    /// "q" (HTTP/3), "t" (HTTP/2 over TCP) or "qt".
    let carriers: String

    func validated() throws -> Self {
        guard (1...64).contains(entrances), ["q", "t", "qt"].contains(carriers),
              sni.map({ !$0.isEmpty && VPNProfile.isHost($0) }) ?? pinned else {
            throw ProfileError.rome
        }
        return self
    }

    /// 「HTTP/3 和 TCP」, 「仅 HTTP/3」 or 「仅 TCP」.
    var carriersTitle: String {
        switch carriers {
        case "q": "仅 HTTP/3"
        case "t": "仅 TCP"
        default: "HTTP/3 和 TCP"
        }
    }

    /// The server name, or 「仅证书指纹」.
    var authenticationTitle: String { sni ?? "仅证书指纹" }
}

struct WireGuardProfile: Codable, Sendable, Equatable {
    let tunnelAddresses: [String]
    let peerPublicKey: String

    func validated() throws -> Self {
        guard (1...2).contains(tunnelAddresses.count), Self.isKey(peerPublicKey) else {
            throw ProfileError.wireGuard
        }
        var families = Set<Bool>()
        for address in tunnelAddresses {
            let parts = address.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2, let prefix = Int(parts[1]), VPNProfile.isIP(String(parts[0])) else {
                throw ProfileError.wireGuard
            }
            let ipv6 = parts[0].contains(":")
            guard (1...(ipv6 ? 128 : 32)).contains(prefix), families.insert(ipv6).inserted else {
                throw ProfileError.wireGuard
            }
        }
        return self
    }

    static func isKey(_ key: String) -> Bool {
        guard let bytes = Data(base64Encoded: key), bytes.count == 32 else { return false }
        return bytes.contains { $0 != 0 }
    }
}

struct EncryptedDNSProfile: Codable, Sendable, Equatable {
    let url: URL
    let bootstrapServers: [String]

    func validated() throws -> Self {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme?.lowercased() == "https", let host = parts.host,
              VPNProfile.isHost(VPNProfile.unbracket(host)),
              parts.port.map({ (1...65535).contains($0) }) ?? true,
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              (1...4).contains(bootstrapServers.count),
              bootstrapServers.allSatisfy(VPNProfile.isIP) else {
            throw ProfileError.encryptedDNS
        }
        return self
    }
}

struct WireGuardCredential: Codable, Sendable {
    let privateKey: String
    let relayKey: String
    let presharedKey: String?
    /// The same server's Cuven Rome link from a 2-in-1 code (its seed and entrances), kept with the
    /// Solomon keys in one keychain item; nil for a Solomon-only code.
    var romeLink: String? = nil

    init(privateKey: String, relayKey: String, presharedKey: String?, romeLink: String? = nil) {
        self.privateKey = privateKey
        self.relayKey = relayKey
        self.presharedKey = presharedKey
        self.romeLink = romeLink
    }

    func encoded() throws -> String {
        guard WireGuardProfile.isKey(privateKey), WireGuardProfile.isKey(relayKey),
              presharedKey.map(WireGuardProfile.isKey) ?? true else {
            throw ProfileError.wireGuard
        }
        if let romeLink, !romeLink.utf8.starts(with: "ROME1:".utf8) || romeLink.utf8.count > 2048 {
            throw ProfileError.rome
        }
        return String(decoding: try JSONEncoder().encode(self), as: UTF8.self)
    }

    static func decode(_ string: String) throws -> Self {
        let value = try JSONDecoder().decode(Self.self, from: Data(string.utf8))
        _ = try value.encoded()
        return value
    }
}

enum AutoConnect: String, Codable, Sendable, CaseIterable, Identifiable {
    case off
    case all
    case wifi
    case cellular

    var id: Self { self }

    var title: String {
        switch self {
        case .off: "关闭"
        case .all: "所有网络"
        case .wifi: "仅 Wi-Fi"
        case .cellular: "仅蜂窝网络"
        }
    }
}

enum ProfileError: LocalizedError {
    /// The scan error for an HY2 link, and the one-time notice when an HY2 configuration is removed.
    static let hysteriaRemovedText = "Hysteria 2 已不再支持，请扫描 Cuven Solomon 或 Cuven Rome 的二维码"

    case endpoint
    case serverName
    case dns
    /// A `hysteria2://` or `hy2://` link: Hysteria 2 is no longer supported.
    case hysteriaRemoved
    case credential
    case wireGuard
    /// A ROME1: link the core refused, or a Rome profile without its summary. Never the link's text.
    case rome
    case romeSmart
    case numericSecurityEndpoint
    case encryptedDNS
    case certificatePin
    case name

    var errorDescription: String? {
        switch self {
        case .endpoint: "服务器地址或端口无效。"
        case .serverName: "服务器名称无效。请重新扫描二维码。"
        case .dns: "DNS 设置无效。"
        case .hysteriaRemoved: Self.hysteriaRemovedText
        case .credential: "连接凭据无效。"
        case .numericSecurityEndpoint: "智能模式和高安全模式要求服务器地址是 IP。请关闭这两个模式，或改用含服务器 IP 的二维码。"
        case .encryptedDNS: "加密 DNS 设置无效。"
        case .certificatePin: "证书 SHA-256 指纹无效。"
        case .wireGuard: "Cuven Solomon 密钥或隧道地址无效。"
        case .rome: "Cuven Rome 二维码无效。"
        case .romeSmart: "Cuven Rome 暂不支持智能模式。"
        case .name: "配置名称无效。"
        }
    }
}
