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
