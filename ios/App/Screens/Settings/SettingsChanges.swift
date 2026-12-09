import Foundation

// Which 设置 rows the unsaved draft changes (SPEC11 §2.2 「changed-dots on modified rows」) and
// how many there are for the floating bar. Foundation only, so the Linux XCTests run it
// (Tests/SettingsChangesTests.swift). The controller still decides what a save does; this only
// compares what the rows show.

/// A row of 设置, or of a protocol's page, that can carry a changed dot.
enum SettingsField: String, CaseIterable, Hashable, Sendable {
    case protocolChoice
    case alwaysOn
    case autoConnect
    case dns
    case blockLAN
    case preventBypass
    case trackerBlocking
    /// Cuven Solomon's page: 模式, 传输方式, 混淆强度.
    case solomonMode
    case solomonTransport
    case solomonObfuscation
    /// Cuven Rome's page.
    case romeMode
    case romeTransport
    case romeObfuscation

    /// The rows of one protocol's page, for the dot on the link that opens it.
    static func page(solomon: Bool) -> Set<SettingsField> {
        solomon ? [.solomonMode, .solomonTransport, .solomonObfuscation]
            : [.romeMode, .romeTransport, .romeObfuscation]
    }
}

/// What the 设置 rows show, from the draft or from the saved profile.
struct SettingsValues: Equatable, Sendable {
    var transport: VPNTransport
    var alwaysOn: Bool
    var autoConnect: AutoConnect
    /// nil: DNS saved by an earlier version that matches no preset.
    var dns: DNSPreset?
    var blockLAN: Bool
    var preventBypass: Bool
    var trackerBlocking: Bool
    var solomon: ProtocolSettings
    var rome: ProtocolSettings

    init(transport: VPNTransport, alwaysOn: Bool, autoConnect: AutoConnect, dns: DNSPreset?, blockLAN: Bool,
         preventBypass: Bool, trackerBlocking: Bool = true, solomon: ProtocolSettings, rome: ProtocolSettings) {
        self.transport = transport
        self.alwaysOn = alwaysOn
        self.autoConnect = autoConnect
        self.dns = dns
        self.blockLAN = blockLAN
        self.preventBypass = preventBypass
        self.trackerBlocking = trackerBlocking
        self.solomon = solomon
        // Cuven Rome never has 智能 (VPNProfile keeps it off).
        var rome = rome
        rome.smartMode = false
        self.rome = rome
    }

    /// The saved values.
    init(profile: VPNProfile) {
        self.init(
            transport: profile.transport, alwaysOn: profile.alwaysOn, autoConnect: profile.autoConnect,
            dns: DNSPreset(profile: profile), blockLAN: profile.blockLAN, preventBypass: profile.preventBypass,
            trackerBlocking: profile.trackerBlocking, solomon: profile.solomonSettings, rome: profile.romeSettings
        )
    }
}

enum SettingsChanges {
    /// A row that has no place on 设置 while its value is the default shows only while the draft or the
    /// saved value is not (so a row switched back stays, with its dot, until it is saved). A setting
    /// that is on is never hidden. Used by DNS, 防止应用绕过 VPN, 自动连接, 传输方式 and 混淆强度.
    static func showsUnlessDefault<Value: Equatable>(draft: Value, saved: Value?, default defaultValue: Value) -> Bool {
        draft != defaultValue || (saved ?? defaultValue) != defaultValue
    }

    /// The rows whose draft value differs from the saved one.
    ///
    /// - Parameters:
    ///   - saved: nil before anything is saved: a first configuration has no dots (every row is
    ///     new) and the bar says 「有未保存的更改」.
    ///   - draftDiffers: the controller's `hasUnsavedChanges`. When it is true but no row
    ///     differs, the change is one no switch shows — another server or a new scan of the same
    ///     protocol — and it belongs to 协议.
    static func fields(draft: SettingsValues, saved: SettingsValues?, draftDiffers: Bool) -> Set<SettingsField> {
        guard let saved, draftDiffers else { return [] }
        var fields = Set<SettingsField>()
        if draft.transport != saved.transport { fields.insert(.protocolChoice) }
        if draft.alwaysOn != saved.alwaysOn { fields.insert(.alwaysOn) }
        if draft.autoConnect != saved.autoConnect { fields.insert(.autoConnect) }
        if draft.dns != saved.dns { fields.insert(.dns) }
        if draft.blockLAN != saved.blockLAN { fields.insert(.blockLAN) }
        if draft.preventBypass != saved.preventBypass { fields.insert(.preventBypass) }
        if draft.trackerBlocking != saved.trackerBlocking { fields.insert(.trackerBlocking) }
        if draft.solomon.smartMode != saved.solomon.smartMode
            || draft.solomon.highSecurity != saved.solomon.highSecurity { fields.insert(.solomonMode) }
        if draft.solomon.transportPreference != saved.solomon.transportPreference { fields.insert(.solomonTransport) }
        if draft.solomon.obfuscationLevel != saved.solomon.obfuscationLevel { fields.insert(.solomonObfuscation) }
        if draft.rome.highSecurity != saved.rome.highSecurity { fields.insert(.romeMode) }
        if draft.rome.transportPreference != saved.rome.transportPreference { fields.insert(.romeTransport) }
        if draft.rome.obfuscationLevel != saved.rome.obfuscationLevel { fields.insert(.romeObfuscation) }
        if fields.isEmpty { fields.insert(.protocolChoice) }
        return fields
    }

    /// The floating bar's message: 「2 项未保存」 (short, so the bar stays one capsule on a phone),
    /// or 「有未保存的更改」 when nothing is counted (a first configuration).
    static func message(count: Int) -> String {
        count > 0 ? "\(count) 项未保存" : "有未保存的更改"
    }
}
