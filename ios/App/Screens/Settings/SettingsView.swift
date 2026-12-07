import SwiftUI
import UserNotifications

/// 设置 (SPEC11 §2): four groups in the Panels language (refs R1–R7, VISUAL11 §3.3).
///
/// 1. 连接: 协议 (menu), 传输方式 (segmented with the selected option's line), 始终开启,
///    自动连接 (menu), DNS (menu).
/// 2. 安全: 智能模式 first; when a mode includes settings, the rows it enforces collapse into one
///    quiet 「已包含：…」 line that expands to show them (ST8); then 高安全模式, 后量子加密,
///    阻止局域网访问, 防止应用绕过 VPN.
/// 3. 隐私与流量: 混淆强度 (step slider), 例外网络, 通知.
/// 4. 通用: 外观 (menu), 实验性功能, 隐私说明, 开源许可, 版本.
/// Every 实验性 switch lives on 实验性功能 (ROADMAP16 decision 30, D-05); 报文大小整形 moved there.
/// 诊断 moved to 诊断与安全 (SPEC11 §1).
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

    @State private var included = PanelDisclosureState()
    @State private var selectionHaptics = 0

    var body: some View {
        PanelPage("设置", eyebrow: eyebrow, description: "连接、安全和隐私选项。修改后保存即可生效。", level: .root) {
            banners
        } content: {
            connectionSection
            securitySection
            privacySection
            generalSection
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: bannerKeys)
        .sensoryFeedback(.selection, trigger: selectionHaptics)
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
    private var hostIsIP: Bool {
        guard let server = vpn.server else { return true }
        return VPNProfile.isIP(server.host)
    }

    private static let needsIPReason = "需要服务器地址为 IP 的二维码。"
    private static let tcpFallbackNote = CoreFeatures.tcpFallback ? "（受阻时改用 TCP 备用通道，传输方式为「仅 HTTPS/3」时除外）" : ""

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
            PanelBanner("扫描二维码后可修改连接设置。", title: "尚未添加服务器", glyph: .symbol("qrcode"),
                        actionTitle: "扫描二维码", actionImage: "qrcode.viewfinder") {
                router.scan(.primary)
            }
            .disabled(!vpn.canEdit)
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
                protocolRow
                transportRow
                alwaysOnRow
                autoConnectRow
                dnsRow
            }
        }
    }

    private var protocolRow: some View {
        let options = vpn.protocolOptions
        let selected = vpn.protocolChoice
        return PanelMenuRow(
            "协议",
            value: vpn.server == nil ? "—" : Self.protocolValue(selected),
            lock: lock,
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
                .disabled(!option.isEnabled || !vpn.canEdit)
            }
            if showsAddAlternate {
                Section {
                    Button {
                        router.scan(.alternate)
                    } label: {
                        Label("添加另一种协议", systemImage: "qrcode.viewfinder")
                    }
                    .disabled(!vpn.canScanAlternate)
                }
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
        case .automatic: "自动"
        case .cuvenHTTPS3, .cuvenTCP: "Cuven Solomon"
        case .cuvenLegacyUDP: "Cuven Solomon · UDP"
        case .hysteria2: "Hysteria 2"
        }
    }

    /// A menu item's subtitle: why it cannot be chosen, what is in use, or the warning that
    /// switching turns smart mode off. Details live on 协议说明.
    static func protocolSubtitle(_ option: ProtocolOption) -> String? {
        if let reason = option.reason { return reason }
        if let note = option.activeNote { return note }
        if option.detail.hasSuffix(ProtocolChoice.domainSmartModeNote) { return ProtocolChoice.domainSmartModeNote }
        return nil
    }

    /// Only one protocol is saved, so 自动 has nothing to switch to yet.
    private var showsAddAlternate: Bool {
        guard vpn.server != nil else { return false }
        return Set(vpn.savedServers.map(\.transport)).count < 2
    }

    /// 传输方式: only Cuven Solomon over HTTPS/3 uses it; for the other protocols the control stays
    /// visible, disabled, with the reason on its line.
    private var transportRow: some View {
        let applies = vpn.server == nil || vpn.draftHTTPS3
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
            description: "断线时流量保持阻断，不会绕过 VPN 发出",
            badge: .recommended,
            info: "在所有网络上自动连接，并强制防绕过。隧道运行时断线，流量保持阻断，不会绕过 VPN 发出。",
            isOn: $vpn.alwaysOn,
            lock: lock,
            disabledReason: heldOn && lock == .none ? "连接期间保持开启。点「断开连接」会在确认后关闭它。" : nil,
            changed: changed(.alwaysOn)
        )
    }

    private var autoConnectRow: some View {
        let paused = !vpn.alwaysOn && vpn.autoConnectPaused && vpn.autoConnect != .off
        return PanelMenuRow(
            "自动连接",
            description: paused ? "手动断开已暂停自动连接。保存设置或重新连接即可恢复。" : "在所选网络上由 iOS 按需连接",
            descriptionTone: paused ? .warning : nil,
            value: vpn.alwaysOn ? "所有网络" : vpn.autoConnect.title,
            lock: lock,
            disabledReason: vpn.alwaysOn && lock == .none ? "由「始终开启」决定。" : nil,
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

    // MARK: 2. 安全

    private var securitySection: some View {
        PanelSection("安全") {
            PanelCard {
                smartModeRow
                if vpn.smartMode {
                    includedLine(Self.smartIncludes(vpn.transport),
                                 changed: !changes.isDisjoint(with: [.highSecurity, .postQuantum, .blockLAN, .preventBypass]))
                    if included.expanded {
                        VStack(alignment: .leading, spacing: 0) {
                            includedRow("高安全模式", by: "由智能模式启用")
                            postQuantumIncluded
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
    }

    /// What smart mode enforces, in row order.
    static func smartIncludes(_ transport: VPNTransport) -> [String] {
        var titles = ["高安全模式"]
        if transport == .hy2 { titles.append("后量子加密") }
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
            description: "全部流量经隧道，启用最严格的保护",
            badge: .recommended,
            info: "启用 Cuven Solomon 最严格的设置：全部流量经隧道（包括系统服务，以及 iOS 17.4 及以上的 AirPlay、CarPlay 等设备通信）并阻止局域网，DNS 使用隧道内 HTTPS（开启例外网络时除外），HY2 要求后量子密钥交换，Cuven Solomon 使用 HTTPS/3 载体\(Self.tcpFallbackNote)。服务器地址需为 IP。加密仍由标准 TLS 1.3 和 WireGuard 完成，网络仍能看到连接目标、流量时序和总量。隧道建立后若连接中断，Cuven Solomon 保留路由并持续重连，期间流量被丢弃，直到恢复或你断开连接。",
            isOn: $vpn.smartMode,
            lock: lock,
            disabledReason: needsIP && lock == .none ? Self.needsIPReason : nil,
            changed: changed(.smartMode)
        )
    }

    private var highSecurityRow: some View {
        let needsIP = !hostIsIP && !vpn.highSecurity
        return PanelToggleRow(
            "高安全模式",
            description: "全部流量经隧道，阻止局域网，DNS 加密",
            info: "强制全部流量经隧道（包括系统服务，以及 iOS 17.4 及以上的 AirPlay、CarPlay 等设备通信）、阻止局域网，DNS 使用隧道内 HTTPS。"
                + "服务器地址需为 IP。更新 Cuven Solomon 时 iOS 会停止隧道，隧道重新启动前网络会被阻断。",
            isOn: $vpn.highSecurity,
            lock: lock,
            disabledReason: needsIP && lock == .none ? Self.needsIPReason : nil,
            changed: changed(.highSecurity)
        )
    }

    private static let postQuantumInfo = "要求 TLS 1.3 的 X25519MLKEM768 混合密钥交换，服务器需要支持。仅适用于 Hysteria 2。"

    @ViewBuilder
    private var postQuantumRow: some View {
        switch vpn.transport {
        case .hy2:
            PanelToggleRow(
                "后量子加密",
                description: "要求 X25519MLKEM768 混合密钥交换",
                info: Self.postQuantumInfo,
                isOn: $vpn.requirePostQuantum,
                lock: lock,
                changed: changed(.postQuantum)
            )
        case .cuvenWG:
            postQuantumNotApplicable
        }
    }

    /// Inside smart mode's 「已包含」: enforced for Hysteria 2. Cuven Solomon's line does not list it
    /// (TLS 1.3 negotiates it), so its expansion does not show it either.
    @ViewBuilder
    private var postQuantumIncluded: some View {
        if vpn.transport == .hy2 {
            includedRow("后量子加密", by: "由智能模式启用")
        }
    }

    private var postQuantumNotApplicable: some View {
        PanelRow(PanelRowText(
            title: "后量子加密",
            description: "由 TLS 1.3 协商",
            info: Self.postQuantumInfo + "Cuven Solomon 的密钥交换由 TLS 1.3 协商，实际结果见「诊断与安全」。"
        )) {
            PanelValueText("不适用")
        }
    }

    private var blockLANRow: some View {
        PanelToggleRow(
            "阻止局域网访问",
            description: "关闭后可使用打印机和 AirPlay，但在不可信的 Wi-Fi 上部分流量可能绕过 VPN",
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
                description: "由 iOS 强制应用经隧道，系统例外除外",
                info: "由 iOS 强制所有应用经隧道。DHCP、强制门户登录、VoLTE 等系统例外仍会绕过。"
                    + "更新 Cuven Solomon 时 iOS 会停止隧道；开启此项后，隧道重新启动前网络会被阻断。",
                isOn: $vpn.preventBypass,
                lock: lock,
                changed: changed(.preventBypass)
            )
        }
    }

    // MARK: 3. 隐私与流量

    private var privacySection: some View {
        PanelSection("隐私与流量") {
            PanelCard {
                obfuscationSlider
                if CoreFeatures.trackerShield {
                    TrackerShieldRow(isOn: $vpn.trackerBlocking, lock: lock, changed: changed(.trackerBlocking),
                                     experimental: !(vpn.preventBypass || vpn.strict || vpn.alwaysOn))
                }
                exemptionsRow
                notificationsRow
            }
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
        return PanelLinkRow("例外网络", description: "指定的网站和应用直接连接", value: value, valueTone: tone,
                            route: SettingsRoute.exemptions)
    }

    private var notificationsRow: some View {
        let denied = vpn.notificationPreferences.enabled && vpn.notificationSystemStatus.authorization == .denied
        return PanelLinkRow("通知", value: vpn.notificationSummary, valueTone: denied ? .warning : nil,
                            route: NotificationSettingsRoute.notifications)
    }

    // MARK: 4. 通用

    private var generalSection: some View {
        PanelSection("通用") {
            PanelCard {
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
                                Text("跟随 iOS 的浅色或深色外观")
                            }
                        }
                    }
                }
                experimentalRow
                PanelLinkRow("隐私说明", route: SettingsRoute.privacy)
                PanelLinkRow("开源许可", route: SettingsRoute.licenses)
                PanelRow(PanelRowText(title: "版本")) {
                    PanelValueText(Self.versionText)
                        .textSelection(.enabled)
                }
                .accessibilityElement(children: .combine)
            }
        }
    }

    /// 实验性功能: the value counts the switches on in the draft; a changed one carries the dot.
    private var experimentalRow: some View {
        let values = vpn.settingsDraftValues
        let on = ExperimentalCatalog.onCount(
            ExperimentalCatalog.current, experiments: values.experiments, shaping: values.shaping,
            in: ExperimentalCatalog.Configuration(transport: values.transport, smartMode: values.smartMode,
                                                  https3: vpn.server?.https3 == true, fallback: vpn.automaticFallback)
        )
        return PanelLinkRow("实验性功能", description: "尚在验证的功能，默认关闭",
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
    /// Opens 诊断 from a 设置 page (例外网络's signature notices): 诊断与安全 › 诊断 (SPEC11 §1).
    func openDiagnosticsFromSettings() {
        showSecurity(.diagnostics)
    }
}
