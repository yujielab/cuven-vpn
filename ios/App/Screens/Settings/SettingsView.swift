import SwiftUI
import UserNotifications

/// 设置 (DESIGN-UI §2.4 with SPEC-UI §8.9 and §9.1): grouped setting cards. The VPN rows edit
/// the draft, which the SaveBar saves; switches can only make a code's requirements stricter, and
/// a forced switch shows `.constant(true)` while the draft value stays untouched. 通用 and 关于 are
/// always available.
///
/// Rows stay visible while editing is locked (read-only, not hidden): toggles are disabled, and
/// the banner at the top says why; a row's own rule (for example 「已包含在智能模式中。」) shows
/// under the row. Link rows always navigate; the pickers disable their options instead.
struct SettingsView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system

    @State private var smartModeExpanded = false
    @ScaledMetric(relativeTo: .title) private var logoSize: CGFloat = 56

    var body: some View {
        SettingsPage("设置") {
            if !bannerTexts.isEmpty {
                banners
            }
            connectionSection
            securitySection
            privacySection
            generalSection
            aboutSection
        }
        .animation(Motion.adaptive(Motion.standard, reduceMotion: reduceMotion), value: bannerTexts)
        .navigationDestination(for: SettingsRoute.self) { route in
            destination(route)
        }
        .navigationDestination(for: NotificationSettingsRoute.self) { _ in
            NotificationSettingsView()
        }
    }

    // MARK: Draft state

    /// The VPN rows can change: the controller allows edits and a code has been scanned.
    private var editable: Bool { vpn.canEdit && vpn.server != nil }

    /// Why every VPN row is locked, for VoiceOver (the banner shows it).
    private var lockReason: String? { settingsDraftBlockReason(vpn) }

    /// Smart and high-security mode need a server address that is an IP.
    private var hostIsIP: Bool {
        guard let server = vpn.server else { return true }
        return VPNProfile.isIP(server.host)
    }

    private static let needsIPReason = "需要服务器地址为 IP 的二维码。"
    private static let tcpFallbackNote = CoreFeatures.tcpFallback ? "（受阻时改用 TCP 备用通道，传输方式为「仅 HTTPS/3」时除外）" : ""

    // MARK: Banners

    private var bannerTexts: [String] {
        var texts: [String] = []
        if let reason = vpn.editBlockReason { texts.append(reason) }
        if vpn.loaded && vpn.server == nil { texts.append("noServer") }
        if let error = vpn.error { texts.append(error) }
        return texts
    }

    private var banners: some View {
        VStack(alignment: .leading, spacing: Space.s) {
            if let reason = vpn.editBlockReason {
                Callout(reason, tone: .neutral, systemImage: "lock")
                    .transition(Motion.insert(reduceMotion))
            }
            if vpn.loaded && vpn.server == nil {
                Callout("扫描二维码后可修改连接设置。", tone: .accent, systemImage: "qrcode.viewfinder",
                        actionTitle: "扫描二维码") {
                    router.scan(.primary)
                }
                .disabled(!vpn.canEdit)
                .transition(Motion.insert(reduceMotion))
            }
            if let error = vpn.error {
                Callout(error, tone: .critical)
                    .transition(Motion.insert(reduceMotion))
            }
        }
    }

    // MARK: A. VPN 连接

    private var connectionSection: some View {
        CardSection("VPN 连接") {
            CuvenCard {
                SettingLinkRow(
                    "协议",
                    description: "选择本机与 Cuven Solomon 服务器之间的传输方式。",
                    chip: ValueChip(vpn.server == nil ? "—" : vpn.protocolChoice.title),
                    value: SettingsRoute.protocolPicker
                )
                alwaysOnRow
                autoConnectRow
                if !vpn.alwaysOn && vpn.autoConnectPaused && vpn.autoConnect != .off {
                    CardNoteRow("手动断开已暂停自动连接。保存设置或重新连接即可恢复。", tone: .warning)
                }
            }
        }
    }

    private var alwaysOnRow: some View {
        // While the tunnel runs only an always-on configuration can be saved, so it can only be
        // switched on then; 断开连接 turns it off after a confirmation.
        let heldOn = vpn.tunnelRunning && vpn.alwaysOn
        return SettingToggleRow(
            "始终开启",
            description: "在所有网络上自动连接，并强制防绕过。隧道运行时断线，流量保持阻断，不会绕过 VPN 发出。",
            badges: [.recommended],
            isOn: $vpn.alwaysOn,
            reason: heldOn ? "连接期间保持开启。点「断开连接」会在确认后关闭它。" : nil
        )
        .disabled(!editable || heldOn)
        .settingsLockHint(heldOn ? nil : lockReason)
    }

    private var autoConnectRow: some View {
        let chip: ValueChip
        if vpn.alwaysOn {
            chip = ValueChip("所有网络")
        } else if vpn.autoConnect == .off {
            chip = ValueChip(AutoConnect.off.title, tone: .off)
        } else {
            chip = ValueChip(vpn.autoConnect.title)
        }
        return SettingLinkRow(
            "自动连接",
            description: vpn.alwaysOn ? "始终开启时在所有网络上自动连接。" : "在所选网络类型上由 iOS 按需连接。",
            chip: chip,
            value: SettingsRoute.autoConnect,
            reason: vpn.alwaysOn ? "由「始终开启」决定。" : nil
        )
        .disabled(vpn.alwaysOn)
    }

    // MARK: B. 安全

    private var securitySection: some View {
        CardSection("安全") {
            CuvenCard {
                smartModeRow
                highSecurityRow
                postQuantumRow
                blockLANRow
                bypassRow
                CardFooterStrip(isExpanded: $smartModeExpanded) {
                    Text("了解智能模式")
                } content: {
                    Text("加密仍由标准 TLS 1.3 和 WireGuard 完成。网络仍能看到连接目标、流量时序和总量。隧道建立后若连接中断，Cuven Solomon 保留路由并持续重连，期间流量被丢弃，直到恢复或你断开连接。")
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private var smartModeRow: some View {
        // A domain host cannot turn it on; if it is on anyway, it can still be turned off.
        let needsIP = !hostIsIP && !vpn.smartMode
        return SettingToggleRow(
            "智能模式",
            description: "启用 Cuven Solomon 最严格的设置：全部流量经隧道并阻止局域网，DNS 使用隧道内 HTTPS，HY2 要求后量子密钥交换，Cuven Solomon 使用 HTTPS/3 载体\(Self.tcpFallbackNote)。服务器地址需为 IP。",
            badges: [.recommended],
            isOn: $vpn.smartMode,
            reason: needsIP ? Self.needsIPReason : nil
        )
        .disabled(!editable || needsIP)
        .settingsLockHint(needsIP ? nil : lockReason)
    }

    @ViewBuilder
    private var highSecurityRow: some View {
        let description = "强制全部流量经隧道、阻止局域网，DNS 使用隧道内 HTTPS。服务器地址需为 IP。"
        if vpn.smartMode {
            SettingToggleRow("高安全模式", description: description, isOn: .constant(true),
                             reason: "已包含在智能模式中。")
                .disabled(true)
        } else {
            let needsIP = !hostIsIP && !vpn.highSecurity
            SettingToggleRow("高安全模式", description: description, isOn: $vpn.highSecurity,
                             reason: needsIP ? Self.needsIPReason : nil)
                .disabled(!editable || needsIP)
                .settingsLockHint(needsIP ? nil : lockReason)
        }
    }

    @ViewBuilder
    private var postQuantumRow: some View {
        let description = "要求 TLS 1.3 的 X25519MLKEM768 混合密钥交换，服务器需要支持。仅适用于 Hysteria 2。"
        switch vpn.transport {
        case .hy2:
            if vpn.smartMode {
                SettingToggleRow("后量子加密", description: description, isOn: .constant(true),
                                 reason: "智能模式始终要求。")
                    .disabled(true)
            } else {
                SettingToggleRow("后量子加密", description: description, isOn: $vpn.requirePostQuantum)
                    .disabled(!editable)
                    .settingsLockHint(lockReason)
            }
        case .cuvenWG:
            SettingRow(
                "后量子加密",
                description: description + "Cuven Solomon 的密钥交换由 TLS 1.3 协商，实际结果见「监控」。",
                chip: ValueChip("不适用")
            )
        }
    }

    @ViewBuilder
    private var blockLANRow: some View {
        let description = "VPN 连接期间不与本地网络中的设备通信，例如打印机、电视和 AirDrop。"
        if vpn.strict {
            SettingToggleRow("阻止局域网访问", description: description, isOn: .constant(true),
                             reason: "智能模式和高安全模式始终阻止。")
                .disabled(true)
        } else {
            SettingToggleRow("阻止局域网访问", description: description, isOn: $vpn.blockLAN)
                .disabled(!editable)
                .settingsLockHint(lockReason)
        }
    }

    @ViewBuilder
    private var bypassRow: some View {
        let description = "由 iOS 强制所有应用经隧道。DHCP、强制门户登录、VoLTE 等系统例外仍会绕过。"
        if vpn.strict {
            SettingToggleRow("防止应用绕过 VPN", description: description, isOn: .constant(true),
                             reason: "智能模式和高安全模式始终开启。")
                .disabled(true)
        } else if vpn.alwaysOn {
            SettingToggleRow("防止应用绕过 VPN", description: description, isOn: .constant(true),
                             reason: "始终开启时保持开启。")
                .disabled(true)
        } else {
            SettingToggleRow("防止应用绕过 VPN", description: description, isOn: $vpn.preventBypass)
                .disabled(!editable)
                .settingsLockHint(lockReason)
        }
    }

    // MARK: C. 隐私与流量

    /// 例外网络: sites that connect directly. Not part of the draft, so it is never locked by a code
    /// and never needs the SaveBar.
    private var exemptionsRow: some View {
        let chip: ValueChip
        if !vpn.exemptions.enabled {
            chip = ValueChip("关", tone: .off)
        } else if !vpn.exemptionsAllowed {
            chip = ValueChip("未生效", tone: .warning)
        } else {
            chip = ValueChip("\(vpn.exemptions.rules.count) 条")
        }
        return SettingLinkRow(
            "例外网络",
            description: "指定的网站和应用不经过 VPN，直接连接。",
            chip: chip,
            value: SettingsRoute.exemptions
        )
    }

    private var privacySection: some View {
        CardSection("隐私与流量") {
            CuvenCard {
                SettingLinkRow(
                    "DNS",
                    description: vpn.strict
                        ? "经隧道以 HTTPS 查询所选服务。"
                        : "经隧道以明文 DNS 发往所选服务。智能模式和高安全模式改用 HTTPS。",
                    chip: ValueChip(vpn.dnsPreset?.title ?? "已保存的自定义 DNS"),
                    value: SettingsRoute.dns
                )
                obfuscationRow
                transportPreferenceRow
                shapingRow
                exemptionsRow
            }
        }
    }

    /// Applies to both protocols; smart and high-security mode do not force a level. Like the
    /// other link rows it always navigates, and the picker disables its options while locked.
    @ViewBuilder
    private var obfuscationRow: some View {
        let level = vpn.obfuscationLevel
        SettingLinkRow(
            "流量混淆",
            description: "在报文之间加入随机的掩护流量并打乱保活时间，使流量分析更难判断访问内容和连接时机。",
            chip: vpn.server == nil ? ValueChip("—") : ValueChip(level.title, tone: level == .off ? .off : .neutral),
            value: SettingsRoute.obfuscation
        )
        if vpn.transport == .hy2 && level != .off {
            CardNoteRow(ObfuscationPickerView.hysteria2Note)
        }
    }

    /// 传输方式. Only Cuven Solomon over HTTPS/3 uses it, so for Hysteria 2 and raw UDP the row stays
    /// visible but disabled with the reason, like 报文大小整形. Without a code it navigates like the
    /// other link rows, and the picker says why its options are locked.
    private var transportPreferenceRow: some View {
        let applies = vpn.server == nil || vpn.draftHTTPS3
        let chip: ValueChip
        if vpn.server == nil {
            chip = ValueChip("—")
        } else if applies {
            chip = ValueChip(vpn.transportPreference.title)
        } else {
            chip = ValueChip("不适用")
        }
        return SettingLinkRow(
            "传输方式",
            description: "先用 HTTPS/3 还是 TCP 443。运营商限速或阻断 UDP 时可改为优先 TCP。",
            chip: chip,
            value: SettingsRoute.transportPreference,
            reason: applies ? nil : TransportPreferencePickerView.onlyHTTPS3Reason
        )
        .disabled(!applies)
    }

    private var shapingRow: some View {
        // The profile keeps shaping only for Cuven Solomon in smart mode, so elsewhere the row
        // shows off without touching the draft.
        let available = vpn.transport == .cuvenWG && vpn.smartMode
        return SettingToggleRow(
            "报文大小整形",
            description: "由小型神经网络选择每个报文填充后的大小，不改变时序和总流量，效果未经验证。模型无法加载时连接失败。",
            badges: [.beta],
            isOn: available ? $vpn.experimentalShaping : .constant(false),
            reason: available ? nil : "需要 Cuven Solomon 和智能模式。"
        )
        .disabled(!editable || !available)
        .settingsLockHint(available ? lockReason : nil)
    }

    // MARK: D. 通用

    private var generalSection: some View {
        CardSection("通用") {
            CuvenCard {
                SettingLinkRow(
                    "通知",
                    description: "VPN 中断、拦截流量或被断开时提醒。",
                    chip: notificationChip,
                    value: NotificationSettingsRoute.notifications
                )
                SettingLinkRow("外观", chip: ValueChip(appearance.title), value: SettingsRoute.appearance)
            }
        }
    }

    private var notificationChip: ValueChip {
        let summary = vpn.notificationSummary
        if !vpn.notificationPreferences.enabled { return ValueChip(summary, tone: .off) }
        if vpn.notificationSystemStatus.authorization == .denied { return ValueChip(summary, tone: .warning) }
        return ValueChip(summary)
    }

    // MARK: E. 关于

    private var aboutSection: some View {
        CardSection("关于") {
            CuvenCard {
                aboutHeader
                SettingLinkRow(
                    "隐私与无日志",
                    description: "Cuven Solomon 不收集任何数据。查看本机保存了什么。",
                    value: SettingsRoute.privacy
                )
                SettingLinkRow(
                    "开源许可",
                    description: "Cuven Solomon 使用的开源组件及其许可证。",
                    value: SettingsRoute.licenses
                )
                SettingLinkRow(
                    "诊断",
                    description: "检查签名是否允许应用与隧道扩展通信，以及消息的结果。只在本机读取。",
                    value: SettingsRoute.diagnostics
                )
                SettingRow("版本", chip: ValueChip(Self.versionText))
            }
        }
    }

    private var aboutHeader: some View {
        let size = min(logoSize, HeroMetrics.aboutLogoCap)
        let shape = RoundedRectangle(cornerRadius: size * HeroMetrics.aboutLogoCornerFraction, style: .continuous)
        return HStack(alignment: .center, spacing: Layout.controlGap) {
            Image("SolomonLogo")
                .resizable()
                .interpolation(.high)
                .scaledToFit()
                .frame(width: size, height: size)
                .clipShape(shape)
                .cuvenHairlineRing(shape)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                Text(verbatim: "Cuven Solomon")
                    .cuvenFont(.cardTitle, color: CuvenColor.textPrimary)
                Text("Hysteria 2 与 Cuven Solomon 双协议 VPN，只通过二维码配置。")
                    .cuvenFont(.rowDetail)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, Layout.rowPaddingV)
        .accessibilityElement(children: .combine)
        .cuvenCardRow()
    }

    /// 「{CFBundleShortVersionString} ({CFBundleVersion})」.
    private static var versionText: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "—"
        guard let build = info?["CFBundleVersion"] as? String, !build.isEmpty else { return version }
        return "\(version) (\(build))"
    }

    // MARK: Pushes

    @ViewBuilder
    private func destination(_ route: SettingsRoute) -> some View {
        switch route {
        case .protocolPicker:
            ProtocolPickerView()
        case .autoConnect:
            AutoConnectPickerView()
        case .dns:
            DNSPickerView()
        case .obfuscation:
            ObfuscationPickerView()
        case .transportPreference:
            TransportPreferencePickerView()
        case .exemptions:
            ExemptionsView()
        case .exemptionRules:
            ExemptionRulesView()
        case .appearance:
            AppearancePickerView()
        case .privacy:
            PrivacyView()
        case .licenses:
            LicensesView()
        case .license(let module):
            LicenseDetailView(module: module)
        case .diagnostics:
            DiagnosticsView()
        }
    }
}
