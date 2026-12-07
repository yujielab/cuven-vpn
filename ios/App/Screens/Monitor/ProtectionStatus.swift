import Foundation

// The protection checklist's content (SPEC-UI §7.8, DESIGN-UI §2.2.6 with CRITIQUE-UI B4). Pure:
// rows come either from the running tunnel's snapshot (what is in force now) or from a saved or
// drafted configuration (what applies at the next connection). The copy never claims more than
// README verifies: only reconnecting says traffic is held.

/// How far one protection is in force.
enum ProtectionLevel: Equatable, Sendable {
    case on
    case partial
    case off
    /// Not known yet, or not applicable to this configuration.
    case unavailable
    /// The kill switch is holding traffic right now (reconnecting).
    case intercepting
}

struct ProtectionRow: Identifiable, Equatable, Sendable {
    enum Kind: String, Sendable, CaseIterable {
        case killSwitch, bypass, dns, postQuantum, obfuscation, ipv6
    }

    let kind: Kind
    let title: String
    let detail: String
    let pill: String
    let level: ProtectionLevel

    var id: Kind { kind }
}

struct ProtectionSummary: Equatable, Sendable {
    let rows: [ProtectionRow]
    /// Rows with level `.on`.
    let enabledCount: Int
    /// The card header pill: 「n 项已开启」, or 「未连接 · 下次连接时生效」 for a configuration.
    let header: String
    /// Built from a configuration, not from the running tunnel.
    let configured: Bool
}

/// The protection-relevant switches of a configuration, as plain values, so a saved profile and
/// an unsaved draft map the same way.
struct ConfiguredProtection: Equatable, Sendable {
    var alwaysOn: Bool
    /// All-network routing (`includeAllNetworks`).
    var preventsBypass: Bool
    /// High-security or smart mode: system services through the tunnel and DNS over HTTPS.
    var strict: Bool
    /// Hysteria 2 that requires a post-quantum key exchange.
    var postQuantumRequired: Bool
    /// The start installs the 例外网络 layer and with it the extension's plain resolver, in place of
    /// DNS over HTTPS (`ExemptionGate.installsResolver`, D13-TRUTH).
    var exemptionResolver: Bool
    /// iOS 17.4 or later: device communication can go through the tunnel.
    var deviceCommunicationSupported: Bool = {
        if #available(iOS 17.4, *) { return true }
        return false
    }()

    init(alwaysOn: Bool, preventsBypass: Bool, strict: Bool, postQuantumRequired: Bool, exemptionResolver: Bool) {
        self.alwaysOn = alwaysOn
        self.preventsBypass = preventsBypass
        self.strict = strict
        self.postQuantumRequired = postQuantumRequired
        self.exemptionResolver = exemptionResolver
    }

    /// `exemptionsEnabled`: the 例外网络 switch as saved (`ExemptionSettings.enabled`).
    init(_ profile: VPNProfile, exemptionsEnabled: Bool) {
        self.init(alwaysOn: profile.alwaysOn,
                  preventsBypass: profile.preventsBypass,
                  strict: profile.strict,
                  postQuantumRequired: profile.transport == .hy2 && profile.requirePostQuantum,
                  exemptionResolver: ExemptionGate.installsResolver(enabled: exemptionsEnabled, profile: profile))
    }

    /// How the system's DNS will leave the device, as the extension decides it (`TunnelDNSChoice`):
    /// the 例外网络 resolver first, then DNS over HTTPS in the strict modes, else plain DNS.
    var dnsPath: TunnelDNSPath {
        if exemptionResolver { return .corePlain }
        return strict ? .osDoH : .plain
    }
}

enum ProtectionStatus {
    static let configuredHeader = "未连接 · 下次连接时生效"

    // MARK: Live

    static func live(_ s: TunnelStatsSnapshot) -> ProtectionSummary {
        live(s.protection, transport: s.transport, carrier: s.carrier, keyExchange: s.keyExchange, phase: s.phase)
    }

    /// What the running tunnel enforces now.
    static func live(_ p: TunnelStatsSnapshot.Protection, transport: String, carrier: String?,
                     keyExchange: String?, phase: String) -> ProtectionSummary {
        var rows: [ProtectionRow] = []
        rows.append(killSwitch(alwaysOn: p.alwaysOn, reconnecting: phase == "reconnecting"))
        rows.append(bypass(on: p.includeAllNetworks, systemServices: p.systemServices,
                           deviceCommunication: p.deviceCommunication))
        rows.append(dns(path: p.dnsPathValue, https: p.dns == "https"))
        rows.append(postQuantum(p.postQuantum, keyExchange: keyExchange))
        if let obfuscation = p.obfuscation {
            rows.append(obfuscationRow(obfuscation, transport: transport, relayCover: p.relayCover))
        }
        rows.append(ipv6(includeAllNetworks: p.includeAllNetworks, ipv6: p.ipv6))
        let enabled = rows.filter { $0.level == .on }.count
        return ProtectionSummary(rows: rows, enabledCount: enabled, header: "\(enabled) 项已开启", configured: false)
    }

    // MARK: Configured

    static func configured(_ profile: VPNProfile, exemptionsEnabled: Bool, obfuscationTitle: String?) -> ProtectionSummary {
        configured(ConfiguredProtection(profile, exemptionsEnabled: exemptionsEnabled), obfuscationTitle: obfuscationTitle)
    }

    /// What a configuration will enforce at the next connection. `obfuscationTitle` is the
    /// profile's `ObfuscationLevel.title`; nil hides that row.
    static func configured(_ c: ConfiguredProtection, obfuscationTitle: String?) -> ProtectionSummary {
        var rows: [ProtectionRow] = []
        rows.append(killSwitch(alwaysOn: c.alwaysOn, reconnecting: false))
        // 连接 saves an older strict configuration again with the flag (iOS 17.4 or later).
        rows.append(bypass(on: c.preventsBypass, systemServices: c.strict,
                           deviceCommunication: c.deviceCommunicationSupported ? c.strict : nil))
        rows.append(dns(path: c.dnsPath, https: c.strict))
        if c.postQuantumRequired {
            rows.append(ProtectionRow(kind: .postQuantum, title: "后量子", detail: "连接时要求后量子密钥交换",
                                      pill: "已强制", level: .on))
        } else {
            rows.append(ProtectionRow(kind: .postQuantum, title: "后量子", detail: "密钥交换方式由服务器协商，连接后显示",
                                      pill: "连接后可见", level: .unavailable))
        }
        if let obfuscationTitle {
            rows.append(ProtectionRow(kind: .obfuscation, title: "流量混淆", detail: "下次连接时使用的混淆级别",
                                      pill: obfuscationTitle, level: .unavailable))
        }
        if c.preventsBypass {
            rows.append(ProtectionRow(kind: .ipv6, title: "IPv6 防泄漏", detail: "IPv6 流量不会在隧道外发出",
                                      pill: "连接后生效", level: .unavailable))
        } else {
            rows.append(ipv6Bypassable)
        }
        let enabled = rows.filter { $0.level == .on }.count
        return ProtectionSummary(rows: rows, enabledCount: enabled, header: configuredHeader, configured: true)
    }

    // MARK: Rows

    private static func killSwitch(alwaysOn: Bool, reconnecting: Bool) -> ProtectionRow {
        let detail = alwaysOn
            ? "隧道运行时断线保持阻断；始终开启时 iOS 自动重连"
            : "隧道运行时断线保持阻断；手动断开后流量直接发出"
        if reconnecting {
            return ProtectionRow(kind: .killSwitch, title: "断网保护", detail: detail, pill: "拦截中",
                                 level: .intercepting)
        }
        return ProtectionRow(kind: .killSwitch, title: "断网保护", detail: detail,
                             pill: alwaysOn ? "始终开启" : "仅连接期间", level: alwaysOn ? .on : .partial)
    }

    /// `deviceCommunication` nil: an extension that does not report it.
    static func bypass(on: Bool, systemServices: Bool, deviceCommunication: Bool?) -> ProtectionRow {
        guard on else {
            return ProtectionRow(kind: .bypass, title: "防绕过", detail: "部分应用的流量可能不经 VPN",
                                 pill: "可绕过", level: .partial)
        }
        let detail: String
        switch (systemServices, deviceCommunication) {
        case (true, true): detail = "系统服务和 AirPlay、CarPlay 等设备通信也经隧道"
        case (true, false): detail = "系统服务也经隧道；AirPlay、CarPlay 等设备通信仍绕过，下次在 Cuven Solomon 中连接后也经隧道"
        case (true, nil): detail = "系统服务也经隧道"
        case (false, _): detail = "APNs、Wi-Fi 通话、AirPlay 等系统例外仍绕过"
        }
        return ProtectionRow(kind: .bypass, title: "防绕过", detail: detail, pill: "已强制", level: .on)
    }

    /// The DNS row from the path the extension installed (`dnsPath`); from an extension that predates
    /// it, or a path this version does not know, from the legacy `dns` field (`https`).
    private static func dns(path: TunnelDNSPath?, https: Bool) -> ProtectionRow {
        switch path ?? (https ? .osDoH : .plain) {
        case .osDoH:
            ProtectionRow(kind: .dns, title: "加密 DNS", detail: "DNS 经隧道以 HTTPS 查询", pill: "HTTPS", level: .on)
        case .corePlain:
            ProtectionRow(kind: .dns, title: "加密 DNS",
                          detail: "例外网络开启：例外网站直接解析，其他 DNS 以明文经隧道发往所选服务",
                          pill: "经隧道", level: .off)
        case .plain:
            ProtectionRow(kind: .dns, title: "加密 DNS", detail: "明文 DNS 经隧道发往所选服务，由服务器转发",
                          pill: "经隧道", level: .off)
        }
    }

    private static func postQuantum(_ value: String, keyExchange: String?) -> ProtectionRow {
        let carrierDetail = keyExchange.map { "\($0)（TLS 1.3 载体）" } ?? "TLS 1.3 载体"
        switch value {
        case "required":
            return ProtectionRow(kind: .postQuantum, title: "后量子", detail: carrierDetail, pill: "已强制", level: .on)
        case "negotiated":
            return ProtectionRow(kind: .postQuantum, title: "后量子", detail: carrierDetail, pill: "已协商", level: .on)
        case "classical":
            return ProtectionRow(kind: .postQuantum, title: "后量子", detail: carrierDetail, pill: "经典", level: .off)
        case "notApplicable":
            return ProtectionRow(kind: .postQuantum, title: "后量子", detail: "旧版 UDP 配置不使用 TLS",
                                 pill: "不适用", level: .unavailable)
        default:
            return ProtectionRow(kind: .postQuantum, title: "后量子", detail: "连接后可见", pill: "—",
                                 level: .unavailable)
        }
    }

    /// The effective level the extension reports (strong runs as balanced in Low Data Mode), and
    /// the level the server granted on the current connection (SPEC4 §8.2). Hysteria 2 only
    /// randomizes its keepalives. `relayCover` is nil while no engine runs, which says nothing
    /// about the server yet.
    private static func obfuscationRow(_ level: String, transport: String, relayCover: Int64?) -> ProtectionRow {
        let title = "流量混淆"
        guard let value = ObfuscationLevel(rawValue: level) else {
            return ProtectionRow(kind: .obfuscation, title: title, detail: "此版本无法显示该级别", pill: "—",
                                 level: .unavailable)
        }
        if value == .off {
            return ProtectionRow(kind: .obfuscation, title: title, detail: "固定保活间隔，未加入掩护流量",
                                 pill: value.title, level: .off)
        }
        if transport == VPNTransport.hy2.rawValue {
            // Not a fault the user can fix: cover traffic does not apply to Hysteria 2.
            return ProtectionRow(kind: .obfuscation, title: title, detail: "Hysteria 2：仅随机保活", pill: "仅保活",
                                 level: .unavailable)
        }
        guard let relayCover else {
            return ProtectionRow(kind: .obfuscation, title: title, detail: "连接后显示服务器是否加入下行掩护流量",
                                 pill: value.title, level: .unavailable)
        }
        if relayCover >= 1 {
            return ProtectionRow(kind: .obfuscation, title: title, detail: "掩护流量和随机时序，上下行",
                                 pill: value.title, level: .on)
        }
        return ProtectionRow(kind: .obfuscation, title: title, detail: "服务器未升级：仅上行混淆", pill: "仅上行",
                             level: .partial)
    }

    private static func ipv6(includeAllNetworks: Bool, ipv6: String) -> ProtectionRow {
        guard includeAllNetworks, ipv6 == "tunneled" || ipv6 == "blocked" else { return ipv6Bypassable }
        return ProtectionRow(kind: .ipv6, title: "IPv6 防泄漏", detail: "IPv6 流量不会在隧道外发出",
                             pill: ipv6 == "tunneled" ? "经隧道" : "已阻断", level: .on)
    }

    private static let ipv6Bypassable = ProtectionRow(
        kind: .ipv6, title: "IPv6 防泄漏", detail: "未强制全部流量经隧道时，应用可直接使用 IPv6",
        pill: "可绕过", level: .partial
    )
}
