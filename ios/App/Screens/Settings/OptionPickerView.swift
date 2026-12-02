import SwiftUI

// The option pickers of 设置 (DESIGN-UI §2.4.2): one card of rows with a checkmark on the
// selected one. Choosing a VPN option changes the draft at once (the SaveBar appears); nothing is
// popped. 外观 is not part of the VPN draft and applies immediately.

/// A generic picker page: a lead, a card of options and a footer. While `blockReason` is set every
/// option is disabled and a callout says why (link rows always navigate, SPEC-UI §8.9).
struct OptionPickerView<Value: Hashable>: View {
    private let title: String
    private let lead: String?
    private let options: [PickerOption<Value>]
    @Binding private var selection: Value
    private let footer: String?
    private let blockReason: String?
    /// Counts taps on options, so the selection haptic follows the user's choice only (a draft
    /// that is discarded, reloaded or forced by another switch stays silent).
    @State private var userSelections = 0

    init(_ title: String, lead: String? = nil, options: [PickerOption<Value>], selection: Binding<Value>,
         footer: String? = nil, blockReason: String? = nil) {
        self.title = title
        self.lead = lead
        self.options = options
        _selection = selection
        self.footer = footer
        self.blockReason = blockReason
    }

    var body: some View {
        SettingsPage(title) {
            VStack(alignment: .leading, spacing: Space.m) {
                if let lead {
                    PageLead(lead)
                }
                if let blockReason {
                    Callout(blockReason, tone: .neutral, systemImage: "lock")
                }
                VStack(alignment: .leading, spacing: Space.xs) {
                    CuvenCard {
                        ForEach(options) { option in
                            OptionRow(title: option.title, detail: option.detail, reason: option.reason,
                                      isSelected: option.value == selection) {
                                let changed = selection != option.value
                                selection = option.value
                                if changed { userSelections += 1 }
                            }
                            .disabled(blockReason != nil || option.reason != nil)
                        }
                    }
                    if let footer {
                        SettingsFootnote(footer)
                    }
                }
            }
        }
        .sensoryFeedback(.selection, trigger: userSelections)
    }
}

/// Why the VPN draft cannot change now, for the pickers: the controller's reason, or the missing
/// server.
@MainActor
func settingsDraftBlockReason(_ vpn: VPNController) -> String? {
    if let reason = vpn.editBlockReason { return reason }
    return vpn.server == nil ? "扫描二维码后可修改连接设置。" : nil
}

/// 设置 › 自动连接.
struct AutoConnectPickerView: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        OptionPickerView(
            "自动连接",
            lead: "在所选网络类型上由 iOS 按需连接。手动断开会暂停自动连接，保存设置或重新连接即可恢复。",
            options: AutoConnect.allCases.map { mode in
                PickerOption(mode, title: mode.title, detail: Self.detail(mode))
            },
            selection: $vpn.autoConnect,
            footer: footer,
            blockReason: blockReason
        )
    }

    private var blockReason: String? {
        if vpn.alwaysOn { return "始终开启时在所有网络上自动连接。关闭始终开启后可选择网络类型。" }
        return settingsDraftBlockReason(vpn)
    }

    private var footer: String? {
        guard !vpn.alwaysOn, vpn.autoConnectPaused, vpn.autoConnect != .off else { return nil }
        return "手动断开已暂停自动连接。保存设置或重新连接即可恢复。"
    }

    private static func detail(_ mode: AutoConnect) -> String {
        switch mode {
        case .off: "只在你点「连接」时连接。"
        case .all: "在任何网络上自动连接。"
        case .wifi: "连接 Wi-Fi 时自动连接，其他网络上断开。"
        case .cellular: "使用蜂窝网络时自动连接，其他网络上断开。"
        }
    }
}

/// 设置 › DNS. "已保存的自定义 DNS" (tag nil) is listed only while a profile from an earlier
/// version carries it; choosing a preset replaces it for good.
struct DNSPickerView: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        OptionPickerView(
            "DNS",
            lead: "DNS 查询经隧道发往所选服务。",
            options: options,
            selection: $vpn.dnsPreset,
            footer: vpn.strict
                ? "智能模式和高安全模式以 HTTPS 查询所选服务，并拦截应用直接发出的明文 DNS。"
                : "查询经隧道以明文 DNS 发往所选服务。智能模式和高安全模式改用 HTTPS。",
            blockReason: settingsDraftBlockReason(vpn)
        )
    }

    private var options: [PickerOption<DNSPreset?>] {
        var options = DNSPreset.allCases.map { preset in
            PickerOption<DNSPreset?>(preset, title: preset.title, detail: Self.detail(preset))
        }
        if vpn.hasSavedCustomDNS {
            options.append(PickerOption<DNSPreset?>(
                nil, title: "已保存的自定义 DNS", detail: "早期版本保存的设置。选择其他服务后无法恢复。"
            ))
        }
        return options
    }

    private static func detail(_ preset: DNSPreset) -> String {
        switch preset {
        case .cloudflare: "1.1.1.1 · 默认"
        case .quad9: "9.9.9.9 · 拦截已知恶意域名"
        case .google: "8.8.8.8"
        }
    }
}

/// 设置 › 流量混淆 (SPEC4 §8.2; replaces DESIGN-UI §2.4.2, which predates the cuts). Binds the
/// draft's level; the SaveBar saves it like any other switch.
struct ObfuscationPickerView: View {
    @EnvironmentObject private var vpn: VPNController

    static let hysteria2Note = "Hysteria 2 只随机化保活时间。"

    var body: some View {
        OptionPickerView(
            "流量混淆",
            options: ObfuscationLevel.allCases.map { level in
                PickerOption(level, title: Self.title(level), detail: Self.detail(level))
            },
            selection: $vpn.obfuscationLevel,
            footer: "流量混淆使流量分析更难判断访问的内容和连接时机，但不能隐藏服务器地址、连接时长和总流量。下行混淆需要已升级的 Cuven Solomon 服务器。\(Self.hysteria2Note)",
            blockReason: settingsDraftBlockReason(vpn)
        )
    }

    static func title(_ level: ObfuscationLevel) -> String {
        level == .balanced ? "\(level.title)（推荐）" : level.title
    }

    static func detail(_ level: ObfuscationLevel) -> String {
        switch level {
        case .off: "固定保活间隔，不加入掩护流量，流量最少。"
        case .balanced: "随机保活时间，在连接开始、空闲之后和新连接建立时加入少量掩护流量。约多用 10%–15% 流量，延迟几乎不变。"
        case .strong: "另外持续填补流量间隙，并让每个报文随机延迟最多 20 毫秒。可多用 50% 以上流量，通话和游戏的延迟会增加。低数据模式下按“平衡”运行。"
        }
    }
}

/// 设置 › 传输方式 (SPEC8-transport §3). Binds the draft's preference; the SaveBar saves it like 流量混淆,
/// and a running always-on tunnel restarts with it. Only Cuven Solomon over HTTPS/3 uses it, so for
/// other protocols every option is disabled and the callout says why.
struct TransportPreferencePickerView: View {
    @EnvironmentObject private var vpn: VPNController

    static let onlyHTTPS3Reason = "只适用于 Cuven Solomon · HTTPS/3。"
    static let footer = "默认「自动」适合大多数网络：HTTPS/3 通常更快，网络限速或阻断 UDP 时才比较 TCP。运营商长期限速或阻断 UDP 时，可选「优先 TCP」。"

    var body: some View {
        OptionPickerView(
            "传输方式",
            lead: "Cuven Solomon 可经 HTTPS/3（QUIC）或 TCP 443 上的 TLS 传输，两者同样加密。",
            options: TransportPreference.allCases.map { preference in
                PickerOption(preference, title: Self.title(preference), detail: preference.detail)
            },
            selection: $vpn.transportPreference,
            footer: Self.footer,
            blockReason: blockReason
        )
    }

    private var blockReason: String? {
        if let reason = settingsDraftBlockReason(vpn) { return reason }
        return vpn.draftHTTPS3 ? nil : "传输方式\(Self.onlyHTTPS3Reason)"
    }

    static func title(_ preference: TransportPreference) -> String {
        preference == .auto ? "\(preference.title)（推荐）" : preference.title
    }
}

/// 设置 › 外观. Stored in UserDefaults, not in the VPN configuration; applies at once.
struct AppearancePickerView: View {
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system

    var body: some View {
        OptionPickerView(
            "外观",
            options: AppAppearance.allCases.map { value in
                PickerOption(value, title: value.title, detail: value == .system ? "跟随 iOS 的浅色或深色外观。" : nil)
            },
            selection: $appearance,
            footer: "立即生效，不需要保存。外观只保存在本机，不属于 VPN 设置。"
        )
    }
}
