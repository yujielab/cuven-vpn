import Foundation

// The core's own switches at tunnel start. The app has no switches for them: the extension hands the core's
// `ExperimentalSet` only the conditions of the configuration (no saved ids, no arm), so the core's defaults
// decide, and reads back which of its features are on.

enum ExperimentalStart {
    /// The condition keys of core/mobile/experimental.go that a configuration meets: "cuven"
    /// (Cuven Solomon), "rome" (Cuven Rome), "smart" (智能模式), the carrier ("https3" or "rawudp"), and "high"
    /// (高安全模式). `https3` is the server code's HTTPS/3
    /// requirement; smart mode always uses that carrier.
    static func conditions(transport: VPNTransport?, smartMode: Bool, https3: Bool, highSecurity: Bool = false) -> [String] {
        var keys: [String] = []
        if transport == .cuvenWG {
            keys.append("cuven")
            keys.append(smartMode || https3 ? "https3" : "rawudp")
        }
        if transport == .rome { keys.append("rome") }
        if smartMode { keys.append("smart") }
        if highSecurity { keys.append("high") }
        return keys
    }

    static func conditions(_ profile: VPNProfile, fallback: Bool = false) -> [String] {
        conditions(transport: profile.transport, smartMode: profile.smartMode, https3: profile.https3Camouflage,
                   highSecurity: profile.highSecurity) + (fallback ? ["fallback"] : [])
    }

    /// 提前安装隧道设置 (core/mobile/experimental_earlysettings.go).
    static let earlySettings = "early-settings"
    /// 唤醒后立即重连 (core/mobile/experimental_wakeredial.go).
    static let wakeRedial = "wake-redial"

    /// Whether `on`, the ids `ExperimentalSet` returned, names `id`.
    static func isOn(_ id: String, in on: String) -> Bool {
        on.split(separator: ",").contains { $0.trimmingCharacters(in: .whitespaces) == id }
    }

    /// 隧道拥塞控制 (core/mobile/experimental_tunnelcc.go): the choice ids in the order of the
    /// engine's modes, `Engine.setTunnelCC`: 1 断路器, 2 BBRv3, 3 自动. The picker's first choice has no id and is
    /// the engine's default (自动): mode 0 means "call nothing". The core no longer lists "tunnel-cc-auto" and never
    /// turns it on; it stays here harmlessly.
    static let tunnelCCChoices = ["tunnel-cc-breaker", "tunnel-cc-bbr3", "tunnel-cc-auto"]

    /// The engine's tunnel congestion control mode for `on`, the ids `ExperimentalSet` returned:
    /// the mode of the one choice it turned on, otherwise 0 (no choice: the extension leaves the engine's
    /// default, 自动). The core turns on at most one, never in 高安全模式 and only over HTTPS/3.
    static func tunnelCCMode(on: String) -> Int64 {
        let ids = Set(on.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
        let chosen = tunnelCCChoices.indices.filter { ids.contains(tunnelCCChoices[$0]) }
        return chosen.count == 1 ? Int64(chosen[0] + 1) : 0
    }

    private static func isTokenScalar(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar {
        case "a"..."z", "A"..."Z", "0"..."9", "-": true
        default: false
        }
    }
}
