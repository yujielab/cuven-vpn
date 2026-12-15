import SwiftUI
import UserNotifications

/// 「其它」 (APP.md 「What the app must be」): the last part of the one screen, as folded rows that open in place:
/// 服务器 (scan, delete), 例外网络, 通知, 高级 (始终开启, 局域网, 自动连接, DNS, 防止应用绕过 VPN, 追踪器拦截, 外观)
/// and 关于 (隐私说明, 诊断, 开源许可, 版本). The VPN rows edit the draft, which the floating bar saves as before.
struct OtherSection: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system
    /// A server name that reads like an address is hidden while the screen is recorded (DESIGN13 H3).
    @SceneRedaction private var redaction

    @State private var selectionHaptics = 0

    @State private var confirmsDeletion = false

    var body: some View {
        PanelSection("其它") {
            PanelCard {
                FoldedGroup("服务器", value: vpn.server.map { redaction.serverName($0.displayName) }) {
                    serverRows
                }
                exemptionsRow
                notificationsRow
                FoldedGroup("高级") {
                    alwaysOnRow
                    allowLANRow
                    autoConnectRow
                    dnsRow
                    bypassRow
                    if CoreFeatures.trackerShield {
                        TrackerShieldRow(isOn: $vpn.trackerBlocking, lock: lock, changed: changed(.trackerBlocking),
                                         experimental: !(vpn.preventBypass || vpn.strict || vpn.alwaysOn))
                    }
                    appearanceRow
                }
                FoldedGroup("关于") {
                    PanelLinkRow("隐私说明", route: SettingsRoute.privacy)
                    PanelLinkRow("诊断", description: "检查问题、安全组件和模型", route: SettingsRoute.diagnostics)
                    PanelLinkRow("开源许可", route: SettingsRoute.licenses)
                    PanelRow(PanelRowText(title: "版本")) {
                        PanelValueText(Self.versionText)
                            .textSelection(.enabled)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
        .sensoryFeedback(.selection, trigger: selectionHaptics)
    }

    // MARK: 服务器

    @ViewBuilder
    private var serverRows: some View {
        PanelButtonRow(vpn.server == nil ? "扫描二维码" : "扫描新的二维码", chevron: .push) {
            router.scan(.primary)
        }
        .disabled(!vpn.canEdit)
        if vpn.server != nil {
            Button(role: .destructive) {
                confirmsDeletion = true
            } label: {
                PanelRow(PanelRowText(title: "删除服务器", description: "移除 VPN 配置和全部密钥"))
            }
            .buttonStyle(.plain)
            .foregroundStyle(CuvenColor.criticalText)
            .disabled(!vpn.canDelete)
            .accessibilityHint(vpn.deleteBlockReason ?? "")
            .confirmationDialog("删除服务器？", isPresented: $confirmsDeletion, titleVisibility: .visible) {
                Button("删除", role: .destructive) {
                    Task { await vpn.deleteConfiguration() }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("无法撤销。之后再扫描同一个多设备二维码，会占用一个新的设备名额。")
            }
        }
    }

    private var appearanceRow: some View {
        PanelMenuRow("外观", value: appearance.title) {
            ForEach(AppAppearance.allCases, id: \.self) { value in
                Toggle(isOn: Binding(
                    get: { appearance == value },
                    set: { isOn in
                        guard isOn, appearance != value else { return }
                        appearance = value
                        selectionHaptics += 1
                    }
                )) {
                    Text(value.title)
                    if value == .system {
                        Text("跟随 iOS")
                    }
                }
            }
        }
    }

    // MARK: State

    /// How the VPN rows' controls behave now.
    private var lock: PanelRowLock { vpn.settingsRowLock }

    /// A lock that lasts until the user acts (disconnect, or reload), as opposed to a save or a
    /// read in progress.
    private var persistentLock: Bool {
        (vpn.tunnelRunning && !vpn.savedAlwaysOn) || (!vpn.loaded && !vpn.busy)
    }

    private var changes: Set<SettingsField> { vpn.settingsChanges }

    private func changed(_ field: SettingsField) -> Bool { changes.contains(field) }

    /// 「连接期间不能修改。先断开连接；…」 → a title and the rest; a single sentence stays text.
    static func splitFirstSentence(_ text: String) -> (title: String?, text: String) {
        guard let end = text.firstIndex(of: "。") else { return (nil, text) }
        let rest = text[text.index(after: end)...].trimmingCharacters(in: .whitespaces)
        guard !rest.isEmpty else { return (nil, text) }
        return (String(text[..<end]), rest)
    }

    /// The row's value: the choice without its 「（推荐）」.
    static func protocolValue(_ choice: ProtocolChoice) -> String {
        switch choice {
        case .cuvenHTTPS3, .cuvenTCP: "Cuven Solomon"
        case .cuvenLegacyUDP: "Cuven Solomon · UDP"
        case .cuvenRome: "Cuven Rome"
        }
    }

    /// A menu item's subtitle: why it cannot be chosen, what is in use, or the warning that
    /// switching turns smart mode off. Details live on 协议说明.
    static func protocolSubtitle(_ option: ProtocolOption) -> String? {
        if let reason = option.reason { return reason }
        if let note = option.activeNote { return note }
        return nil
    }

    private var alwaysOnRow: some View {
        // While the tunnel runs only an always-on configuration can be saved, so it can only be
        // switched on then; 断开连接 turns it off after a confirmation.
        let heldOn = vpn.tunnelRunning && vpn.alwaysOn
        return PanelToggleRow(
            "始终开启",
            description: "断线时也不会漏出流量",
            badge: .recommended,
            info: "在所有网络上自动连接。断线时流量先暂停，恢复后再发出，不会绕过 VPN。",
            isOn: $vpn.alwaysOn,
            lock: lock,
            disabledReason: heldOn && lock == .none ? "连接时保持开启。点「断开连接」可以关闭。" : nil,
            changed: changed(.alwaysOn)
        )
    }

    private var showsAutoConnect: Bool {
        SettingsChanges.showsUnlessDefault(draft: vpn.autoConnect, saved: vpn.configuredProfile?.autoConnect, default: .off)
    }

    private var showsDNS: Bool {
        SettingsChanges.showsUnlessDefault(draft: vpn.dnsPreset, saved: vpn.configuredProfile.map { DNSPreset(profile: $0) },
                                           default: .cloudflare)
    }

    private var showsBypass: Bool {
        SettingsChanges.showsUnlessDefault(draft: vpn.preventBypass, saved: vpn.configuredProfile?.preventBypass, default: true)
    }

    private var autoConnectRow: some View {
        let paused = vpn.autoConnectPaused && vpn.autoConnect != .off
        return PanelMenuRow(
            "自动连接",
            description: paused ? "已暂停，重新连接即可恢复" : "旧版设置。开启「始终开启」可代替它",
            descriptionTone: paused ? .warning : nil,
            value: vpn.autoConnect.title,
            lock: lock,
            changed: changed(.autoConnect)
        ) {
            ForEach(AutoConnect.allCases) { mode in
                Toggle(isOn: Binding(
                    get: { vpn.autoConnect == mode },
                    set: { isOn in
                        guard isOn, vpn.autoConnect != mode else { return }
                        vpn.autoConnect = mode
                        selectionHaptics += 1
                    }
                )) {
                    Text(mode.title)
                    Text(AutoConnectCopy.detail(mode))
                }
            }
        }
    }

    private var dnsRow: some View {
        PanelMenuRow(
            "DNS",
            description: DNSCopy.rowDescription(strict: vpn.strict, exemptionResolver: vpn.draftInstallsExemptionResolver),
            value: vpn.server == nil ? "—" : (vpn.dnsPreset?.title ?? "自定义"),
            lock: lock,
            changed: changed(.dns)
        ) {
            ForEach(DNSPreset.allCases) { preset in
                dnsChoice(preset, title: preset.title, detail: DNSCopy.detail(preset))
            }
            if vpn.hasSavedCustomDNS {
                dnsChoice(nil, title: DNSCopy.savedCustomTitle, detail: DNSCopy.savedCustomDetail)
            }
        }
    }

    private func dnsChoice(_ preset: DNSPreset?, title: String, detail: String) -> some View {
        Toggle(isOn: Binding(
            get: { vpn.dnsPreset == preset },
            set: { isOn in
                guard isOn, vpn.dnsPreset != preset else { return }
                vpn.dnsPreset = preset
                selectionHaptics += 1
            }
        )) {
            Text(title)
            Text(detail)
        }
    }

    /// 防止应用绕过 VPN, shown only while it is off in the draft or the saved profile. Always-on and the
    /// strict modes keep it on anyway, and the row says so.
    @ViewBuilder
    private var bypassRow: some View {
        if vpn.alwaysOn {
            PanelToggleRow("防止应用绕过 VPN", isOn: .constant(true), included: "始终开启时保持开启")
        } else if vpn.strict {
            PanelToggleRow("防止应用绕过 VPN", isOn: .constant(true), included: "智能和高安全模式下保持开启")
        } else {
            PanelToggleRow(
                "防止应用绕过 VPN",
                description: "让所有应用都走 VPN",
                info: "由 iOS 让所有应用走 VPN。少数系统功能，如登录 Wi-Fi 的网页和 VoLTE 通话，仍会绕过。开启后，更新应用时网络会短暂中断。",
                isOn: $vpn.preventBypass,
                lock: lock,
                changed: changed(.preventBypass)
            )
        }
    }

    /// 允许访问局域网设备: today's 阻止局域网访问 the other way round, with the same default (off). A
    /// strict mode on either protocol's page blocks the local network, and the row says so.
    private var allowLANRow: some View {
        let forced = vpn.strict
        return PanelToggleRow(
            "允许访问局域网设备",
            description: "可用打印机、隔空播放等",
            info: "开启后可以使用打印机和隔空播放，但部分流量可能不走 VPN。智能和高安全模式会阻止访问局域网。",
            isOn: Binding(get: { !vpn.blockLAN && !forced }, set: { vpn.blockLAN = !$0 }),
            lock: lock,
            disabledReason: forced && lock == .none ? "智能和高安全模式下不可用。" : nil,
            changed: changed(.blockLAN)
        )
    }

    /// 例外网络: not part of the draft, so a code never locks it and it never needs the bar.
    private var exemptionsRow: some View {
        let value: String
        var tone: PanelStrip.Tone?
        if !vpn.exemptions.enabled {
            value = "关"
        } else if !vpn.exemptionsAllowed {
            value = "未生效"
            tone = .warning
        } else {
            value = "\(vpn.exemptions.rules.count) 条"
        }
        return PanelLinkRow("例外网络", description: "这些网站和应用不走 VPN", value: value, valueTone: tone,
                            route: SettingsRoute.exemptions)
    }

    private var notificationsRow: some View {
        let denied = vpn.notificationPreferences.enabled && vpn.notificationSystemStatus.authorization == .denied
        return PanelLinkRow("通知", value: vpn.notificationSummary, valueTone: denied ? .warning : nil,
                            route: NotificationSettingsRoute.notifications)
    }

    /// 「{CFBundleShortVersionString} ({CFBundleVersion})」.
    /// 「0.2.1 (123) · 提交 1a2b3c4d5e6f」, as 诊断 shows it (`AppVersionText`).
    private static var versionText: String {
        AppVersionText.make(Bundle.main.infoDictionary)
    }

}

// MARK: - Draft values for the rows and the floating bar

extension VPNController {
    /// How the VPN rows' controls of 设置 and its pages behave now: locked before a scan and while
    /// a lock lasts until the user acts (connected without 始终开启, or a failed read), busy while a
    /// save or a read is in progress.
    var settingsRowLock: PanelRowLock {
        if server == nil { return .locked }
        if canEdit { return .none }
        return (tunnelRunning && !savedAlwaysOn) || (!loaded && !busy) ? .locked : .busy
    }

    /// What the 设置 rows show from the draft.
    var settingsDraftValues: SettingsValues {
        SettingsValues(
            transport: transport, alwaysOn: alwaysOn, autoConnect: autoConnect, dns: dnsPreset,
            blockLAN: blockLAN, preventBypass: preventBypass, trackerBlocking: trackerBlocking,
            solomon: solomonSettings, rome: romeSettings
        )
    }

    /// The rows the unsaved draft changes.
    var settingsChanges: Set<SettingsField> {
        SettingsChanges.fields(
            draft: settingsDraftValues,
            saved: configuredProfile.map(SettingsValues.init(profile:)),
            draftDiffers: hasUnsavedChanges
        )
    }
}

extension AppRouter {
    /// Opens 诊断 from a 设置 page (例外网络's signature notices): 设置 › 诊断.
    func openDiagnosticsFromSettings() {
        showSecurity(.diagnostics)
    }
}
