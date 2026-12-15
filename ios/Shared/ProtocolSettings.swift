import Foundation

/// What one protocol's page in 设置 edits: its 模式 (智能 and 高安全), 混淆强度 and 传输方式. A profile keeps
/// one block for Cuven Solomon and one for Cuven Rome, so changing one page never touches the other.
/// Tunnel-wide settings (routes and LAN, 防止应用绕过 VPN, DNS, 始终开启, 例外网络) are not here.
struct ProtocolSettings: Codable, Sendable, Equatable {
    var smartMode: Bool = false
    var highSecurity: Bool = false
    var obfuscationLevel: ObfuscationLevel = .balanced
    var transportPreference: TransportPreference = .auto

    init(smartMode: Bool = false, highSecurity: Bool = false, obfuscationLevel: ObfuscationLevel = .balanced,
         transportPreference: TransportPreference = .auto) {
        self.smartMode = smartMode
        self.highSecurity = highSecurity
        self.obfuscationLevel = obfuscationLevel
        self.transportPreference = transportPreference
    }

    /// An absent or unknown value never makes a saved profile unreadable: it loads as the default.
    init(from decoder: any Decoder) throws {
        let saved = try decoder.container(keyedBy: CodingKeys.self)
        smartMode = (try? saved.decodeIfPresent(Bool.self, forKey: .smartMode)) ?? false
        highSecurity = (try? saved.decodeIfPresent(Bool.self, forKey: .highSecurity)) ?? false
        obfuscationLevel = (try? saved.decodeIfPresent(ObfuscationLevel.self, forKey: .obfuscationLevel)) ?? .balanced
        transportPreference = (try? saved.decodeIfPresent(TransportPreference.self, forKey: .transportPreference)) ?? .auto
    }

    private enum CodingKeys: String, CodingKey {
        case smartMode, highSecurity, obfuscationLevel, transportPreference
    }

    /// 智能 and 高安全 share one policy: numeric server IP, HTTPS DNS, all-network routing with LAN
    /// blocking, and the strict packet policy in the core.
    var strict: Bool { smartMode || highSecurity }

    /// 混淆强度 and 传输方式 have no row while they are at their defaults; each shows while it is not.
    var obfuscationIsDefault: Bool { obfuscationLevel == .balanced }
    var transportIsDefault: Bool { transportPreference == .auto }
}

/// 模式: the one choice on a protocol's page. 智能 writes smart=1 and high=0, 标准 clears both, 高安全 writes
/// smart=0 and high=1. A saved profile with both set shows as 智能 and keeps 高安全 until the user picks
/// a mode.
enum ModeChoice: String, CaseIterable, Identifiable, Sendable {
    case smart, standard, high

    var id: Self { self }

    /// The mode 「推荐」 marks, and the one a new profile starts in. The one place that decides it; where
    /// the code does not allow it, `recommended(allowing:)` falls back to 标准.
    static let recommended = ModeChoice.smart

    static func recommended(allowing allowed: Set<ModeChoice>) -> ModeChoice {
        allowed.contains(recommended) ? recommended : .standard
    }

    init(_ settings: ProtocolSettings) {
        self = settings.smartMode ? .smart : settings.highSecurity ? .high : .standard
    }

    func applying(to settings: ProtocolSettings) -> ProtocolSettings {
        var next = settings
        next.smartMode = self == .smart
        next.highSecurity = self == .high
        return next
    }

    /// A new profile's settings for this protocol: the recommended mode where it is allowed.
    static func defaultSettings(allowing allowed: Set<ModeChoice>) -> ProtocolSettings {
        recommended(allowing: allowed).applying(to: ProtocolSettings())
    }

    var title: String {
        switch self {
        case .smart: "智能"
        case .standard: "标准"
        case .high: "高安全"
        }
    }

    /// One plain line on Cuven Rome's page: its server dials every destination for the device in every
    /// mode, so it sees which sites you connect to (never the content of HTTPS traffic).
    var romeLine: String {
        switch self {
        case .standard: "速度最快。服务器代你连接网站，能看到你访问哪些网站。"
        case .smart: "Cuven Rome 没有智能。"
        case .high: "设置最严格：连接和重连稍慢，不保存会话记录。服务器仍能看到你访问哪些网站。"
        }
    }

    func line(solomon: Bool) -> String { solomon ? line : romeLine }

    /// The 模式 row's help (APP.md: one line, about 20 characters). The full `line(solomon:)` stays on each
    /// choice in the menu, where the mode is chosen, so what the server can see is never dropped.
    func shortLine(solomon: Bool) -> String {
        switch self {
        case .standard: solomon ? "最快，服务器替你连接网站" : "最快，服务器能看到你访问的网站"
        case .smart: solomon ? "只转发加密数据，自动调节" : romeLine
        case .high: solomon ? "最严格，连接稍慢" : "最严格，服务器仍能看到访问的网站"
        }
    }

    /// One plain line: what the mode protects and what it costs.
    var line: String {
        switch self {
        case .standard: "速度最快：服务器替你建立每个连接，能接触连接中的数据（加密网站的内容仍然加密）。"
        case .smart: "服务器只转发加密数据，不替你建立连接；线路和速度自动调节。"
        case .high: "最严格：固定保守的设置，连接和重连较慢。"
        }
    }

    /// The modes a code allows for one protocol. 标准 is always allowed.
    /// - Parameters:
    ///   - solomon: Cuven Solomon's page (false: Cuven Rome's).
    ///   - hostIsIP: the server's address is an IP; 智能 and 高安全 need it for Cuven Solomon (Cuven Rome's
    ///     entrances are always IP addresses, read by the core only).
    ///   - https3: the code offers the HTTPS/3 carrier, which 智能 always uses.
    static func allowed(solomon: Bool, hostIsIP: Bool, https3: Bool) -> Set<ModeChoice> {
        var modes: Set<ModeChoice> = [.standard]
        if solomon {
            if hostIsIP { modes.insert(.high) }
            if hostIsIP && https3 { modes.insert(.smart) }
        } else {
            modes.insert(.high)
        }
        return modes
    }

    /// Why `mode` cannot be picked; nil when it can.
    static func reason(for mode: ModeChoice, solomon: Bool, hostIsIP: Bool, https3: Bool) -> String? {
        guard mode != .standard else { return nil }
        if !solomon { return mode == .smart ? ProfileError.romeSmart.localizedDescription : nil }
        if !hostIsIP { return "需要服务器地址为 IP 的二维码。" }
        if mode == .smart && !https3 { return "这个服务器不支持智能。" }
        return nil
    }
}
