import Foundation

// 实验性功能 at tunnel start (ROADMAP16 decision 30): which experimental features one connection
// runs with. The extension hands the list to the core's `ExperimentalSet` before the engine starts;
// the core ignores ids it does not have, so a list can never turn on something this build lacks.

extension TunnelConfiguration {
    /// startVPNTunnel option key: experimental feature ids, comma-separated, to turn on for this
    /// connection only, on top of the saved configuration's. 对比测试's arm B; the app passes it
    /// only for connections it starts itself.
    static let experimentsKey = "cuven.experiments"
}

enum ExperimentalStart {
    /// The longest option value the extension reads; ids are short tokens.
    static let maxLength = 512

    /// The ids of the start option `value`: comma-separated tokens of letters, digits and "-",
    /// without repeats, in order. Anything else (too long, other characters) is dropped, so a
    /// malformed option turns nothing on.
    static func ids(fromOption value: Any?) -> [String] {
        guard let text = value as? String, text.utf8.count <= maxLength else { return [] }
        var seen = Set<String>()
        return text.split(separator: ",").compactMap { part in
            let id = part.trimmingCharacters(in: .whitespaces)
            guard !id.isEmpty, id.unicodeScalars.allSatisfy(isTokenScalar), seen.insert(id).inserted else { return nil }
            return id
        }
    }

    /// The core's `ExperimentalSet` arguments for a connection with `profile`: the saved ids, the
    /// option's arm ids (kept apart so the core can hold them to its stricter rule) and the
    /// conditions the profile meets.
    /// `fallback`: the configuration has a second profile (automatic fallback, or a smart pair).
    static func coreArguments(profile: VPNProfile, option: Any?, fallback: Bool = false)
        -> (saved: String, arm: String, conditions: String) {
        (profile.experiments.joined(separator: ","), ids(fromOption: option).joined(separator: ","),
         conditions(profile, fallback: fallback).joined(separator: ","))
    }

    /// The arguments of the app process's `ExperimentalSet`: none without a configuration,
    /// otherwise the same as the extension's for `arm`.
    static func appArguments(_ profile: VPNProfile?, arm: String) -> (saved: String, arm: String, conditions: String) {
        guard let profile else { return ("", "", "") }
        return coreArguments(profile: profile, option: arm)
    }

    /// 对比测试's arm in the start options: only on a start the app made itself (its origin key),
    /// never on an on-demand start or one from iOS Settings.
    static func armOption(_ options: [String: Any]?) -> String? {
        guard let options, options[TunnelConfiguration.startOriginKey] as? String == TunnelConfiguration.appStartOrigin
        else { return nil }
        return options[TunnelConfiguration.experimentsKey] as? String
    }

    /// The condition keys of core/mobile/experimental.go that a configuration meets: "cuven"
    /// (Cuven Solomon), "rome" (Cuven Rome), "smart" (智能模式), the carrier ("https3" or "rawudp"), and "high"
    /// (高安全模式, where the core accepts no 对比测试 arm). `https3` is the server code's HTTPS/3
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

    /// 连接前先确认目标 (core/mobile/experimental_dialfirst.go).
    static let dialFirst = "dial-first"
    /// 提前安装隧道设置 (core/mobile/experimental_earlysettings.go).
    static let earlySettings = "early-settings"
    /// 唤醒后立即重连 (core/mobile/experimental_wakeredial.go).
    static let wakeRedial = "wake-redial"
    /// 本机回环（模拟定位）(core/mobile/experimental_loopback.go). The provider reflects the device's own TCP
    /// packets to 10.7.0.1 (LoopbackReflector); kept in step with `LoopbackReflector.experimentID`.
    static let loopbackReflect = "loopback-reflect"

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
