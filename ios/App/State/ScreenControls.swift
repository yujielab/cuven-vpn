import Foundation

/// The one screen's controls (APP.md 「What the app must be」): three sliders with three stops each and the
/// 「智能模式」 switch, mapped onto settings that already exist. Nothing here adds protocol behaviour: every
/// stop writes `ProtocolSettings` (模式, 混淆强度, 传输方式) or the tunnel-wide 阻止局域网 and 追踪器拦截.
/// Pure logic, so the mapping is tested both ways (ScreenControlsTests).
enum ScreenStop: Int, CaseIterable, Comparable, Sendable {
    case low, mid, high

    static func < (lhs: ScreenStop, rhs: ScreenStop) -> Bool { lhs.rawValue < rhs.rawValue }
}

enum ScreenSlider: CaseIterable, Sendable {
    case security, speed, privacy

    var title: String {
        switch self {
        case .security: "安全性"
        case .speed: "速度"
        case .privacy: "隐私保护"
        }
    }

    func stopTitle(_ stop: ScreenStop) -> String {
        switch (self, stop) {
        case (.security, .low): "基本"
        case (.security, .mid): "加强"
        case (.security, .high): "最高"
        case (.speed, .low): "稳定"
        case (.speed, .mid): "自动"
        case (.speed, .high): "最快"
        case (.privacy, .low): "基本"
        case (.privacy, .mid): "平衡"
        case (.privacy, .high): "强"
        }
    }

    /// The one plain line under the slider for the selected stop (APP.md: at most about 20 characters).
    func line(_ stop: ScreenStop) -> String {
        switch (self, stop) {
        case (.security, .low): "可用打印机等局域网设备"
        case (.security, .mid): "不能访问局域网设备，更安全"
        case (.security, .high): "设置最严格，连接稍慢"
        case (.speed, .low): "优先走 TCP，适合限速的网络"
        case (.speed, .mid): "自动选择更快的方式"
        case (.speed, .high): "始终走最快的通道"
        case (.privacy, .low): "不加掩护流量，最省流量"
        case (.privacy, .mid): "少量掩护流量，拦截追踪器"
        case (.privacy, .high): "更多掩护流量，通话会变慢"
        }
    }
}

/// What the three sliders show for one protocol's settings.
struct ScreenControls: Equatable, Sendable {
    var security: ScreenStop
    var speed: ScreenStop
    var privacy: ScreenStop

    func stop(_ slider: ScreenSlider) -> ScreenStop {
        switch slider {
        case .security: security
        case .speed: speed
        case .privacy: privacy
        }
    }

    /// The nearest stops for saved settings. Nothing is written: a value between stops (a 追踪器拦截 that differs
    /// from the 隐私保护 stop, for example) stays as the user chose it, and stays reachable under 「其它 › 高级」.
    init(_ settings: ProtocolSettings, blockLAN: Bool) {
        if settings.smartMode {
            // 智能 blocks the LAN and forwards only encrypted data: shown as 加强 while the app adjusts.
            security = .mid
        } else if settings.highSecurity {
            security = .high
        } else {
            security = blockLAN ? .mid : .low
        }
        speed = switch settings.transportPreference {
        case .preferTCP: .low
        case .auto: .mid
        case .https3Only: .high
        }
        privacy = switch settings.obfuscationLevel {
        case .off: .low
        case .balanced: .mid
        case .strong: .high
        }
    }

    init(security: ScreenStop, speed: ScreenStop, privacy: ScreenStop) {
        self.security = security
        self.speed = speed
        self.privacy = privacy
    }
}

/// The settings a slider stop writes, and what 「智能模式」 does. Each function changes only the knobs its
/// slider owns; the others keep what the user chose.
enum ScreenControlsMap {
    /// 安全性: 基本 = 标准 with the LAN reachable; 加强 = 标准 with the LAN blocked; 最高 = 高安全模式.
    static func applying(security stop: ScreenStop, to settings: ProtocolSettings, blockLAN: Bool)
        -> (settings: ProtocolSettings, blockLAN: Bool) {
        switch stop {
        case .low: (ModeChoice.standard.applying(to: settings), false)
        case .mid: (ModeChoice.standard.applying(to: settings), true)
        // 高安全 blocks the LAN itself; the tunnel-wide choice stays as it was for 标准.
        case .high: (ModeChoice.high.applying(to: settings), blockLAN)
        }
    }

    /// 速度: 稳定 = 优先 TCP; 自动 = 自动; 最快 = 仅 HTTPS/3 (never falls back to the slower TCP carrier).
    static func applying(speed stop: ScreenStop, to settings: ProtocolSettings) -> ProtocolSettings {
        var next = settings
        next.transportPreference = switch stop {
        case .low: .preferTCP
        case .mid: .auto
        case .high: .https3Only
        }
        return next
    }

    /// 隐私保护: 混淆强度 关 / 平衡 / 强; 追踪器拦截 off at 基本, on above it.
    static func applying(privacy stop: ScreenStop, to settings: ProtocolSettings, trackerBlocking: Bool)
        -> (settings: ProtocolSettings, trackerBlocking: Bool) {
        var next = settings
        next.obfuscationLevel = switch stop {
        case .low: .off
        case .mid: .balanced
        case .high: .strong
        }
        return (next, stop != .low)
    }

    /// The stops a slider can reach for this server and protocol, and the one line saying why when it is less than
    /// all three. nil: every stop.
    static func limit(_ slider: ScreenSlider, allowedModes: Set<ModeChoice>, transportApplies: Bool)
        -> (reachable: ClosedRange<Int>, reason: String)? {
        switch slider {
        case .security where !allowedModes.contains(.high):
            (ScreenStop.low.rawValue...ScreenStop.mid.rawValue, "这台服务器的二维码最高到「加强」")
        case .speed where !transportApplies:
            (ScreenStop.mid.rawValue...ScreenStop.mid.rawValue, "这台服务器只有一种通道")
        default:
            nil
        }
    }

    // MARK: 智能模式

    /// The line under the sliders while 「智能模式」 is on.
    static let automaticLine = "智能模式在自动调整"

    /// Cuven Rome's settings while 「智能模式」 is on: its own defaults (标准, 平衡, 自动), whose built-in
    /// choices adapt to the network. Cuven Rome has no 智能 mode of its own.
    static let romeAutomatic = ProtocolSettings()

    /// Whether 「智能模式」 is on. Cuven Solomon: its 智能 mode. Cuven Rome: the app's stored choice; without one
    /// (a new install, or settings from before this screen), on exactly when Rome's settings are its defaults, so
    /// an existing user's own choices never read as automatic.
    static func automatic(solomon: Bool, settings: ProtocolSettings, romeChoice: Bool?) -> Bool {
        if solomon { return settings.smartMode }
        return romeChoice ?? (settings == romeAutomatic)
    }

    /// Turning 「智能模式」 on or off. Off keeps what the screen showed as the starting point.
    static func settingAutomatic(_ on: Bool, solomon: Bool, settings: ProtocolSettings, blockLAN: Bool)
        -> (settings: ProtocolSettings, blockLAN: Bool) {
        if solomon {
            if on { return (ModeChoice.smart.applying(to: settings), blockLAN) }
            // 智能 showed as 加强: 标准 with the LAN blocked.
            return (ModeChoice.standard.applying(to: settings), true)
        }
        return (on ? romeAutomatic : settings, blockLAN)
    }

    /// Why 「智能模式」 cannot be turned on; nil when it can.
    static func automaticReason(solomon: Bool, allowedModes: Set<ModeChoice>) -> String? {
        guard solomon, !allowedModes.contains(.smart) else { return nil }
        return "这台服务器的二维码不支持智能模式"
    }
}
