import SwiftUI
import UserNotifications

/// 设置 (APP.md): the few choices everyone needs, with the rest folded into 高级. Panels language
/// (refs R1–R7, VISUAL11 §3.3).
///
/// 1. 连接: 始终开启, 智能模式, and 协议 for a 2-in-1 code only.
/// 2. 通用: 例外网络, 通知, 外观.
/// 3. 高级 (folded; its header carries the changed dot when a hidden row changed): 传输方式, DNS,
///    the security rows (高安全模式, 后量子加密, 阻止局域网访问, 防止应用绕过 VPN; the ones a mode
///    enforces collapse into one quiet 「已包含：…」 line, ST8), 混淆强度, 追踪器拦截.
/// 4. 关于: 诊断, 隐私说明, 开源许可, 版本. Tapping 版本 seven times shows 5.
/// 5. 开发者 (hidden; `DeveloperMenu`): 实验性功能 and 对比测试, the owner's field tools. Shown once
///    unlocked, and whenever an experiment is on in the draft, so a switch that is on is never hidden.
/// 自动连接 is covered by 始终开启. Its row shows (first in 高级) only for a profile from before that
/// still uses it, 始终开启 off and 自动连接 on, so a setting that is on is never hidden
/// (`SettingsChanges.showsAutoConnect`).
///
/// The VPN rows edit the draft, which the floating bar saves exactly as before (SaveBar.swift):
/// a switch can only make a code's requirements stricter, a forced switch shows on while the
/// draft value stays untouched, and a modified row carries the changed dot. Rows stay visible
/// while editing is locked: one banner under the header says why, and the rows show a small lock
/// instead of repeating it. Long explanations live behind ⓘ.
struct SettingsView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system
    /// A server name that reads like an address is hidden while the screen is recorded (DESIGN13 H3).
    @SceneRedaction private var redaction

    @AppStorage(DeveloperMenu.storageKey) private var developerUnlocked = false

    @State private var included = PanelDisclosureState()
    @State private var advanced = PanelDisclosureState()
    @State private var selectionHaptics = 0
    /// Taps on 版本 toward the developer menu.
    @State private var versionTaps = 0
    @State private var unlockHaptics = 0

    var body: some View {
        PanelPage("设置", eyebrow: eyebrow, description: "改完后点「保存设置」。", level: .root) {
            banners
        } content: {
            connectionSection
            generalSection
            advancedSection
            aboutSection
            if showsDeveloper {
                developerSection
                    .transition(.opacity)
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: bannerKeys)
        .sensoryFeedback(.selection, trigger: selectionHaptics)
        .sensoryFeedback(.success, trigger: unlockHaptics)
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: showsDeveloper)
        .onChange(of: vpn.smartMode) { included = PanelDisclosureState() }
        .onChange(of: vpn.highSecurity) { included = PanelDisclosureState() }
        .navigationDestination(for: SettingsRoute.self) { route in
            destination(route)
        }
        .navigationDestination(for: NotificationSettingsRoute.self) { _ in
            NotificationSettingsView()
        }
    }

    // MARK: State

    /// 「CUVEN SOLOMON · 东京」: whose settings these are, or the page's name before a scan.
    private var eyebrow: String {
        "Cuven Solomon · " + (vpn.server.map { redaction.serverName($0.displayName) } ?? "设置")
    }

    /// How the VPN rows' controls behave now.
    private var lock: PanelRowLock { vpn.settingsRowLock }

    /// A lock that lasts until the user acts (disconnect, or reload), as opposed to a save or a
    /// read in progress.
    private var persistentLock: Bool {
        (vpn.tunnelRunning && !vpn.savedAlwaysOn) || (!vpn.loaded && !vpn.busy)
    }

    private var changes: Set<SettingsField> { vpn.settingsChanges }

    private func changed(_ field: SettingsField) -> Bool { changes.contains(field) }

    /// Smart and high-security mode need a server address that is an IP.
    /// A Cuven Rome draft: v1 has no 智能模式 for it (ROME-CLIENT §9).
    private var isRome: Bool { vpn.server?.transport == .rome }

    private var hostIsIP: Bool {
        guard let server = vpn.server else { return true }
        return VPNProfile.isIP(server.host)
    }

    private static let needsIPReason = "需要服务器地址为 IP 的二维码。"

    // MARK: Banners

    private var bannerKeys: [String] {
        [vpn.editBlockReason ?? "", vpn.loaded && vpn.server == nil ? "noServer" : "", vpn.error ?? ""]
    }

    @ViewBuilder
    private var banners: some View {
        if let reason = vpn.editBlockReason {
            let (title, text) = Self.splitFirstSentence(reason)
            PanelBanner(text, title: title, glyph: persistentLock ? .symbol("lock.fill") : .progress)
                .transition(.opacity)
        }
        if vpn.loaded && vpn.server == nil {
            PanelBanner("在主屏幕扫描二维码后，才能改这些设置。", title: "还没有服务器", glyph: .symbol("qrcode"))
                .transition(.opacity)
        }
        if let error = vpn.error {
            PanelStrip(error, tone: .critical)
                .transition(.opacity)
        }
    }

    /// 「连接期间不能修改。先断开连接；…」 → a title and the rest; a single sentence stays text.
    static func splitFirstSentence(_ text: String) -> (title: String?, text: String) {
        guard let end = text.firstIndex(of: "。") else { return (nil, text) }
        let rest = text[text.index(after: end)...].trimmingCharacters(in: .whitespaces)
        guard !rest.isEmpty else { return (nil, text) }
        return (String(text[..<end]), rest)
    }

    // MARK: 1. 连接

    private var connectionSection: some View {
        PanelSection("连接") {
            PanelCard {
                alwaysOnRow
                smartModeRow
                if vpn.server?.hasBothProtocols == true {
                    protocolRow
                }
            }
        }
    }

    private var protocolRow: some View {
        let options = vpn.protocolOptions
        let selected = vpn.protocolChoice
        return PanelMenuRow(
            "协议",
            value: vpn.server == nil ? "—" : Self.protocolValue(selected),
            // A 2-in-1 server switches protocol while connected, without a restart.
            lock: vpn.canSwitchProtocol ? .none : lock,
            changed: changed(.protocolChoice)
        ) {
            ForEach(options) { option in
                Toggle(isOn: Binding(
                    get: { option.choice == selected },
                    set: { isOn in
                        guard isOn, option.choice != selected else { return }
                        vpn.selectProtocol(option.choice)
                        selectionHaptics += 1
                    }
                )) {
                    Text(option.title)
                    if let subtitle = Self.protocolSubtitle(option) {
                        Text(subtitle)
                    }
                }
                .disabled(!option.isEnabled || !(vpn.canEdit || vpn.canSwitchProtocol))
            }
            Section {
                Button {
                    router.open(.protocolPicker)
                } label: {
                    Label("协议说明", systemImage: "info.circle")
                }
            }
        }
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

    /// 传输方式: Cuven Solomon over HTTPS/3 and a Cuven Rome link with both carriers use it; for the
    /// other protocols the control stays visible, disabled, with the reason on its line.
    private var transportRow: some View {
        let applies = vpn.server == nil || vpn.transportPreferenceApplies
        let detail = applies ? vpn.transportPreference.detail : TransportPreferenceCopy.onlyHTTPS3Reason
        return VStack(alignment: .leading, spacing: Space.xs) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("传输方式")
                    .font(.body)
                    .foregroundStyle(CuvenColor.panelText)
                    .accessibilityHidden(true)
                PanelInfoButton("传输方式", text: TransportPreferenceCopy.explanation)
                    .cuvenCenterOnFirstLine(of: .body)
                Spacer(minLength: 0)
                if lock == .locked {
                    PanelLockGlyph()
                }
            }
            PillSegmentedControl(
                "传输方式",
                items: TransportPreference.allCases.map { PanelPillItem($0, title: $0.title) },
                selection: $vpn.transportPreference
            )
            .disabled(!applies || lock != .none)
            .panelChangedDot(changed(.transportPreference))
            .accessibilityHint(applies ? vpn.transportPreference.detail : TransportPreferenceCopy.onlyHTTPS3Reason)
            Text(detail)
                .font(.footnote)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .id(detail)
                .transition(.opacity)
                .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: detail)
                .accessibilityHidden(true)
        }
        .padding(.vertical, PanelMetrics.rowPaddingDouble)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelRow()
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
        SettingsChanges.showsAutoConnect(alwaysOn: vpn.alwaysOn, draft: vpn.autoConnect,
                                         saved: vpn.configuredProfile?.autoConnect)
    }

    private var autoConnectRow: some View {
        let paused = vpn.autoConnectPaused && vpn.autoConnect != .off
        return PanelMenuRow(
            "自动连接",
            description: paused ? "手动断开后已暂停。保存设置或重新连接即可恢复。" : "旧版设置。开启「始终开启」可代替它",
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

    // MARK: 3. 高级

    /// The rows 高级 folds away.
    private static let advancedFields: Set<SettingsField> = [
        .autoConnect, .transportPreference, .dns, .highSecurity, .postQuantum, .blockLAN, .preventBypass, .obfuscation,
        .trackerBlocking,
    ]

    private var advancedSection: some View {
        PanelSection("高级") {
            PanelCard {
                advancedHeader
                if advanced.expanded {
                    VStack(alignment: .leading, spacing: 0) {
                        if showsAutoConnect {
                            autoConnectRow
                        }
                        transportRow
                        dnsRow
                        securityRows
                        obfuscationSlider
                        if CoreFeatures.trackerShield {
                            TrackerShieldRow(isOn: $vpn.trackerBlocking, lock: lock, changed: changed(.trackerBlocking),
                                             experimental: !(vpn.preventBypass || vpn.strict || vpn.alwaysOn))
                        }
                    }
                    .panelDisclosureContent(advanced, reduceMotion: reduceMotion)
                }
            }
            .animation(PanelMotion.adaptive(PanelMotion.expand, reduceMotion), value: advanced.expanded)
        }
    }

    /// 「显示高级设置」 with a chevron; the chevron carries the changed dot when a folded row differs
    /// from what is saved.
    private var advancedHeader: some View {
        let hiddenChange = !changes.isDisjoint(with: Self.advancedFields)
        return Button {
            PanelDisclosure.toggle($advanced, reduceMotion: reduceMotion)
        } label: {
            HStack(alignment: .center, spacing: Space.s) {
                VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing) {
                    Text(advanced.expanded ? "收起高级设置" : "显示高级设置")
                        .font(.body)
                        .foregroundStyle(CuvenColor.panelText)
                    Text("大多数人不需要改")
                        .font(.footnote)
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                PanelDisclosureChevron(expanded: advanced.expanded)
                    .panelChangedDot(hiddenChange)
            }
            .padding(.vertical, PanelMetrics.rowPaddingSingle)
            .frame(maxWidth: .infinity, minHeight: PanelMetrics.minTapTarget, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(PanelRowButtonStyle())
        .accessibilityValue(advanced.expanded ? "已展开" : "已收起")
        .accessibilityHint(hiddenChange ? "包含未保存的更改" : "")
        .panelRow()
    }

    private var securityRows: some View {
        Group {
            if vpn.smartMode {
                includedLine(Self.smartIncludes(vpn.transport),
                             changed: !changes.isDisjoint(with: [.highSecurity, .postQuantum, .blockLAN, .preventBypass]))
                if included.expanded {
                    VStack(alignment: .leading, spacing: 0) {
                        includedRow("高安全模式", by: "由智能模式启用")
                        includedRow("阻止局域网访问", by: "由智能模式启用")
                        includedRow("防止应用绕过 VPN", by: "由智能模式启用")
                    }
                    .panelDisclosureContent(included, reduceMotion: reduceMotion)
                }
            } else {
                highSecurityRow
                postQuantumRow
                if vpn.highSecurity {
                    includedLine(["阻止局域网访问", "防止应用绕过 VPN"],
                                 changed: !changes.isDisjoint(with: [.blockLAN, .preventBypass]))
                    if included.expanded {
                        VStack(alignment: .leading, spacing: 0) {
                            includedRow("阻止局域网访问", by: "由高安全模式启用")
                            includedRow("防止应用绕过 VPN", by: "由高安全模式启用")
                        }
                        .panelDisclosureContent(included, reduceMotion: reduceMotion)
                    }
                } else {
                    blockLANRow
                    bypassRow
                }
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.expand, reduceMotion), value: vpn.smartMode)
        .animation(PanelMotion.adaptive(PanelMotion.expand, reduceMotion), value: vpn.highSecurity)
    }

    /// What smart mode enforces, in row order.
    static func smartIncludes(_ transport: VPNTransport) -> [String] {
        var titles = ["高安全模式"]
        titles += ["阻止局域网访问", "防止应用绕过 VPN"]
        return titles
    }

    /// The quiet 「已包含：…」 line; its chevron carries the changed dot when a setting it hides
    /// differs from what is saved.
    private func includedLine(_ titles: [String], changed: Bool) -> some View {
        Button {
            PanelDisclosure.toggle($included, reduceMotion: reduceMotion)
        } label: {
            HStack(alignment: .center, spacing: Space.s) {
                Text(SettingsChanges.includedLine(titles))
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                PanelDisclosureChevron(expanded: included.expanded)
                    .panelChangedDot(changed)
            }
            .padding(.vertical, PanelMetrics.rowPaddingSingle)
            .frame(maxWidth: .infinity, minHeight: PanelMetrics.minTapTarget, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(PanelRowButtonStyle())
        .accessibilityValue(included.expanded ? "已展开" : "已收起")
        .accessibilityHint(changed ? "包含未保存的更改。显示包含的设置" : "显示包含的设置")
        .panelRow()
    }

    private func includedRow(_ title: String, by reason: String) -> some View {
        PanelToggleRow(title, isOn: .constant(true), included: reason)
    }

    private var smartModeRow: some View {
        // A domain host cannot turn it on; if it is on anyway, it can still be turned off.
        let needsIP = !hostIsIP && !vpn.smartMode
        return PanelToggleRow(
            "智能模式",
            description: "所有流量都走 VPN，保护最强",
            badge: .recommended,
            info: "所有流量都走 VPN，包括系统服务和隔空播放、CarPlay 等设备通信，并阻止访问局域网。DNS 查询加密（开启例外网络时除外）。需要服务器地址为 IP 的二维码。断线时流量暂停，直到恢复或你断开连接。网络仍能看到你连接的服务器、时间和流量多少。",
            isOn: $vpn.smartMode,
            lock: lock,
            disabledReason: lock != .none ? nil
                : (isRome && !vpn.smartMode) ? ProfileError.romeSmart.localizedDescription
                : needsIP ? Self.needsIPReason : nil,
            changed: changed(.smartMode)
        )
    }

    private var highSecurityRow: some View {
        // Cuven Rome's entrances are always IP addresses (in the link, read by the core only).
        let needsIP = !isRome && !hostIsIP && !vpn.highSecurity
        return PanelToggleRow(
            "高安全模式",
            description: "所有流量走 VPN，阻止局域网",
            info: "所有流量都走 VPN，包括系统服务和设备通信，阻止访问局域网，DNS 查询加密。需要服务器地址为 IP 的二维码。更新应用时网络会短暂中断。",
            isOn: $vpn.highSecurity,
            lock: lock,
            disabledReason: lock != .none ? nil
                : needsIP ? Self.needsIPReason : nil,
            changed: changed(.highSecurity)
        )
    }


    @ViewBuilder
    private var postQuantumRow: some View {
        // Cuven Solomon: TLS 1.3 negotiates it; there is nothing to require (Hysteria 2's switch is gone).
        postQuantumNotApplicable
    }

    private var postQuantumNotApplicable: some View {
        PanelRow(PanelRowText(
            title: "后量子加密",
            description: "自动协商",
            info: "由加密连接自动协商，结果见主屏幕的「连接详情」。"
        )) {
            PanelValueText("不适用")
        }
    }

    private var blockLANRow: some View {
        PanelToggleRow(
            "阻止局域网访问",
            description: "关闭后可用打印机和隔空播放，但部分流量可能不走 VPN",
            isOn: $vpn.blockLAN,
            lock: lock,
            changed: changed(.blockLAN)
        )
    }

    @ViewBuilder
    private var bypassRow: some View {
        if vpn.alwaysOn {
            PanelToggleRow("防止应用绕过 VPN", isOn: .constant(true), included: "始终开启时保持开启")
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


    /// 混淆强度: applies to both protocols; smart and high-security mode do not force a level.
    private var obfuscationSlider: some View {
        StepSlider(
            "混淆强度",
            stops: ObfuscationLevel.allCases.map { level in
                StepSliderStop(level, title: level.title, hint: ObfuscationCopy.hint(level, transport: vpn.transport),
                               hintSymbol: ObfuscationCopy.symbol(level))
            },
            selection: $vpn.obfuscationLevel,
            recommended: .balanced,
            info: ObfuscationCopy.explanation,
            lock: lock,
            changed: changed(.obfuscation)
        )
        .disabled(lock == .busy)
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

    // MARK: 2. 通用

    private var generalSection: some View {
        PanelSection("通用") {
            PanelCard {
                exemptionsRow
                notificationsRow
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
        }
    }

    // MARK: 4. 关于

    private var aboutSection: some View {
        PanelSection("关于") {
            PanelCard {
                PanelLinkRow("诊断", description: "检查问题、安全组件和模型", route: SettingsRoute.diagnostics)
                PanelLinkRow("隐私说明", route: SettingsRoute.privacy)
                PanelLinkRow("开源许可", route: SettingsRoute.licenses)
                PanelRow(PanelRowText(title: "版本")) {
                    PanelValueText(Self.versionText)
                        .textSelection(.enabled)
                }
                .contentShape(Rectangle())
                .onTapGesture(perform: tapVersion)
                .accessibilityElement(children: .combine)
            }
        }
    }

    /// Seven taps on 版本 unlock 开发者 for good (until the app is deleted).
    private func tapVersion() {
        guard !developerUnlocked else { return }
        versionTaps += 1
        if DeveloperMenu.unlocks(afterTaps: versionTaps) {
            developerUnlocked = true
            unlockHaptics += 1
        }
    }

    // MARK: 5. 开发者

    private var showsDeveloper: Bool {
        developerUnlocked || experimentsOn > 0
    }

    private var developerSection: some View {
        PanelSection("开发者") {
            PanelCard {
                experimentalRow
                PanelLinkRow("对比测试", route: SettingsRoute.comparison)
            }
        }
    }

    /// The 实验性功能 switches on in the draft.
    private var experimentsOn: Int {
        let values = vpn.settingsDraftValues
        return ExperimentalCatalog.onCount(
            ExperimentalCatalog.current, experiments: values.experiments, shaping: values.shaping,
            in: ExperimentalCatalog.Configuration(transport: values.transport, smartMode: values.smartMode,
                                                  https3: vpn.server?.https3 == true, fallback: false)
        )
    }

    /// 实验性功能: the value counts the switches on in the draft; a changed one carries the dot.
    private var experimentalRow: some View {
        let on = experimentsOn
        return PanelLinkRow("实验性功能", description: "还在验证的功能，默认关闭",
                            value: on == 0 ? "关" : "\(on) 项", route: SettingsRoute.experimental,
                            changed: changed(.shaping) || changed(.experiments))
    }

    /// 「{CFBundleShortVersionString} ({CFBundleVersion})」.
    /// 「0.2.1 (123) · 提交 1a2b3c4d5e6f」, as 诊断 shows it (`AppVersionText`).
    private static var versionText: String {
        AppVersionText.make(Bundle.main.infoDictionary)
    }

    // MARK: Pushes

    @ViewBuilder
    private func destination(_ route: SettingsRoute) -> some View {
        switch route {
        case .diagnostics:
            SecurityView()
        case .protocolPicker:
            ProtocolPickerView()
        case .exemptions:
            ExemptionsView()
        case .exemptionRules:
            ExemptionRulesView()
        case .privacy:
            PrivacyView()
        case .licenses:
            LicensesView()
        case .license(let module):
            LicenseDetailView(module: module)
        case .experimental:
            ExperimentalView()
        case .comparison:
            ComparisonView()
        }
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
            smartMode: smartMode, highSecurity: highSecurity, requirePostQuantum: requirePostQuantum,
            blockLAN: blockLAN, preventBypass: preventBypass, obfuscation: obfuscationLevel,
            transportPreference: transportPreference, shaping: experimentalShaping,
            experiments: experiments, trackerBlocking: trackerBlocking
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
