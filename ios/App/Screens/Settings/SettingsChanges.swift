import Foundation

// Which 设置 rows the unsaved draft changes (SPEC11 §2.2 「changed-dots on modified rows」) and
// how many there are for the floating bar. Foundation only, so the Linux XCTests run it
// (Tests/SettingsChangesTests.swift). The controller still decides what a save does; this only
// compares what the rows show.

/// A row of 设置 that can carry a changed dot.
enum SettingsField: String, CaseIterable, Hashable, Sendable {
    case protocolChoice
    case transportPreference
    case alwaysOn
    case autoConnect
    case dns
    case smartMode
    case highSecurity
    case postQuantum
    case blockLAN
    case preventBypass
    case obfuscation
    case shaping
    /// 实验性功能 without a field of their own: one row per id on that page, one count here.
    case experiments
    case trackerBlocking
}

/// What the 设置 rows show, from the draft or from the saved profile. Post-quantum and shaping
/// are compared as the profile stores them (`VPNProfile.init` keeps post-quantum only for
/// Hysteria 2, where smart mode turns it on, and shaping only for Cuven Solomon in smart mode).
struct SettingsValues: Equatable, Sendable {
    var transport: VPNTransport
    var alwaysOn: Bool
    var autoConnect: AutoConnect
    /// nil: DNS saved by an earlier version that matches no preset.
    var dns: DNSPreset?
    var smartMode: Bool
    var highSecurity: Bool
    var requirePostQuantum: Bool
    var blockLAN: Bool
    var preventBypass: Bool
    var obfuscation: ObfuscationLevel
    var transportPreference: TransportPreference
    var shaping: Bool
    var experiments: Set<String>
    var trackerBlocking: Bool

    /// The draft's values, made effective the way `VPNProfile` stores them.
    init(transport: VPNTransport, alwaysOn: Bool, autoConnect: AutoConnect, dns: DNSPreset?, smartMode: Bool,
         highSecurity: Bool, requirePostQuantum: Bool, blockLAN: Bool, preventBypass: Bool,
         obfuscation: ObfuscationLevel, transportPreference: TransportPreference, shaping: Bool,
         experiments: Set<String> = [], trackerBlocking: Bool = true) {
        self.transport = transport
        self.alwaysOn = alwaysOn
        self.autoConnect = autoConnect
        self.dns = dns
        self.smartMode = smartMode
        self.highSecurity = highSecurity
        self.requirePostQuantum = transport == .hy2 && (requirePostQuantum || smartMode)
        self.blockLAN = blockLAN
        self.preventBypass = preventBypass
        self.obfuscation = obfuscation
        self.transportPreference = transportPreference
        self.shaping = smartMode && transport == .cuvenWG && shaping
        self.experiments = Set(VPNProfile.experimentIDs(Array(experiments)))
        self.trackerBlocking = trackerBlocking
    }

    /// The saved values.
    init(profile: VPNProfile) {
        self.init(
            transport: profile.transport, alwaysOn: profile.alwaysOn, autoConnect: profile.autoConnect,
            dns: DNSPreset(profile: profile), smartMode: profile.smartMode, highSecurity: profile.highSecurity,
            requirePostQuantum: profile.requirePostQuantum, blockLAN: profile.blockLAN,
            preventBypass: profile.preventBypass, obfuscation: profile.obfuscationLevel,
            transportPreference: profile.transportPreference, shaping: profile.experimentalShaping,
            experiments: Set(profile.experiments), trackerBlocking: profile.trackerBlocking
        )
    }
}

enum SettingsChanges {
    /// 设置 › 高级 › 自动连接 shows only where it still does something or was just changed: 始终开启
    /// off, and 自动连接 on in the draft or in the saved profile (so a row switched to 关闭 stays, with
    /// its dot, until it is saved). A setting that is on is never hidden.
    static func showsAutoConnect(alwaysOn: Bool, draft: AutoConnect, saved: AutoConnect?) -> Bool {
        !alwaysOn && (draft != .off || (saved ?? .off) != .off)
    }

    /// The rows whose draft value differs from the saved one.
    ///
    /// - Parameters:
    ///   - saved: nil before anything is saved: a first configuration has no dots (every row is
    ///     new) and the bar says 「有未保存的更改」.
    ///   - draftDiffers: the controller's `hasUnsavedChanges`. When it is true but no row
    ///     differs, the change is one no switch shows — another server, a new scan of the same
    ///     protocol or the automatic-fallback choice — and it belongs to 协议.
    static func fields(draft: SettingsValues, saved: SettingsValues?, draftDiffers: Bool) -> Set<SettingsField> {
        guard let saved, draftDiffers else { return [] }
        var fields = Set<SettingsField>()
        if draft.transport != saved.transport { fields.insert(.protocolChoice) }
        if draft.transportPreference != saved.transportPreference { fields.insert(.transportPreference) }
        if draft.alwaysOn != saved.alwaysOn { fields.insert(.alwaysOn) }
        if draft.autoConnect != saved.autoConnect { fields.insert(.autoConnect) }
        if draft.dns != saved.dns { fields.insert(.dns) }
        if draft.smartMode != saved.smartMode { fields.insert(.smartMode) }
        if draft.highSecurity != saved.highSecurity { fields.insert(.highSecurity) }
        if draft.requirePostQuantum != saved.requirePostQuantum { fields.insert(.postQuantum) }
        if draft.blockLAN != saved.blockLAN { fields.insert(.blockLAN) }
        if draft.preventBypass != saved.preventBypass { fields.insert(.preventBypass) }
        if draft.obfuscation != saved.obfuscation { fields.insert(.obfuscation) }
        if draft.shaping != saved.shaping { fields.insert(.shaping) }
        if draft.experiments != saved.experiments { fields.insert(.experiments) }
        if draft.trackerBlocking != saved.trackerBlocking { fields.insert(.trackerBlocking) }
        if fields.isEmpty { fields.insert(.protocolChoice) }
        return fields
    }

    /// The 实验性功能 ids whose draft value differs from the saved one, for the changed dots of
    /// that page.
    static func experimentIDs(draft: SettingsValues, saved: SettingsValues?, draftDiffers: Bool) -> Set<String> {
        guard let saved, draftDiffers else { return [] }
        return draft.experiments.symmetricDifference(saved.experiments)
    }

    /// The floating bar's message: 「2 项未保存」 (short, so the bar stays one capsule on a phone),
    /// or 「有未保存的更改」 when nothing is counted (a first configuration).
    static func message(count: Int) -> String {
        count > 0 ? "\(count) 项未保存" : "有未保存的更改"
    }

    /// The 「已包含：…」 line under the mode that includes settings (SPEC11 §2.2).
    static func includedLine(_ titles: [String]) -> String {
        "已包含：" + titles.joined(separator: "、")
    }
}
