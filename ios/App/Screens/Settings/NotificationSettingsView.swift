import SwiftUI
import UIKit
import UserNotifications

// 设置 › 通用 › 通知 (DESIGN5-notify §6). The tunnel extension posts the notices; the app only
// stores the preferences (VPNController hands them to the extension without a restart) and asks
// iOS for permission when the user turns the master switch on, never by itself.

/// The route of the 通知 page. `SettingsRoute` belongs to the shell, so this page adds its own
/// route type to 设置's NavigationPath; SettingsView registers it.
enum NotificationSettingsRoute: Hashable {
    case notifications
}

struct NotificationSettingsView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL

    /// The explanation before iOS's permission prompt.
    @State private var explainsPermission = false
    /// A preference change is being delivered.
    @State private var updating = false

    @ScaledMetric(relativeTo: .body) private var glyphSize: CGFloat = 20

    /// One notice kind as the page lists it.
    private struct KindItem {
        let kind: StatusNoticeKind
        let title: String
        let detail: String
        let glyph: GlyphState
    }

    /// The kinds in the order a connection problem unfolds, then 「TCP 备用通道」, which is listed
    /// only while the core has the TCP fallback carrier (otherwise that notice never fires).
    private static let kinds: [KindItem] = {
        var kinds = [
            KindItem(kind: .reconnecting, title: "正在重新连接", detail: "断线超过 8 秒时", glyph: .progress(nil)),
            KindItem(kind: .blocking, title: "流量已暂停", detail: "断线超过 40 秒时", glyph: .blocked),
            KindItem(kind: .restored, title: "连接已恢复", detail: "断线后恢复时，静默更新", glyph: .done),
            KindItem(kind: .unexpectedStop, title: "意外断开", detail: "被 iOS 或其他 VPN 断开时", glyph: .failed),
            KindItem(kind: .alwaysOnPaused, title: "始终开启已暂停", detail: "在本应用之外断开 VPN 时", glyph: .paused),
            KindItem(kind: .startFailed, title: "连接失败", detail: "自动连接没有成功时", glyph: .failed),
            KindItem(kind: .localNetwork, title: "部分流量可能不走 VPN", detail: "所在 Wi-Fi 设置异常时", glyph: .blocked),
        ]
        if CoreFeatures.tcpFallback {
            kinds.append(KindItem(kind: .tcpFallback, title: "已换用备用通道", detail: "网络受限、自动换用时，静默提醒", glyph: .done))
        }
        return kinds
    }()

    private static let masterOffHint = "先开启「状态通知」。"

    var body: some View {
        PanelPage("通知", description: "连接出问题时提醒你。") {
            systemBanner
            if vpn.mirroredChangesAwaitReconnect {
                MirroredChangesCallout()
            }
        } content: {
            PanelCard {
                PanelToggleRow(
                    "状态通知",
                    description: "应用没打开时也会提醒",
                    isOn: masterBinding,
                    lock: updating ? .busy : .none
                )
            }
            PanelSection("提醒类型", footnote: "只保留一条通知，恢复后自动清除。短暂断线不会提醒。") {
                PanelCard {
                    ForEach(Array(Self.kinds.enumerated()), id: \.element.kind) { index, item in
                        kindRow(item, index: index)
                    }
                }
            }
            PanelSection("锁屏与隐私", footnote: "通知在本机生成，不经过任何服务器，不含服务器地址或名称。") {
                PanelCard {
                    systemSettingRow("锁屏预览", description: "建议选「解锁时」", value: previewsTitle)
                    if system.timeSensitive != .notSupported {
                        systemSettingRow("时间敏感通知", description: "专注模式下也能提醒",
                                         value: system.timeSensitive == .enabled ? "开" : "关")
                    }
                }
            }
        }
        .task { await vpn.refreshNotificationSettings() }
        .onChange(of: scenePhase) { _, phase in
            // For example after returning from iOS Settings.
            if phase == .active {
                Task { await vpn.refreshNotificationSettings() }
            }
        }
        .alert("开启状态通知？", isPresented: $explainsPermission) {
            Button("继续") { setEnabled(true) }
            Button("取消", role: .cancel) {}
        } message: {
            Text(permissionExplanation)
        }
    }

    /// With 显示预览 at 始终 the lock screen shows a notice in full, so the explanation also
    /// recommends 解锁时 before iOS asks.
    private var permissionExplanation: String {
        let explanation = "VPN 断线或被断开时，应用会提醒你。接下来 iOS 会请求你的许可。"
        guard system.showPreviews == .always else { return explanation }
        return explanation + "建议在 iOS 设置里把「显示预览」设为「解锁时」。"
    }

    // MARK: State

    private var system: NotificationSystemStatus { vpn.notificationSystemStatus }
    private var enabled: Bool { vpn.notificationPreferences.enabled }
    private var denied: Bool { system.authorization == .denied }

    // MARK: Banners

    @ViewBuilder
    private var systemBanner: some View {
        if denied {
            PanelStrip("通知已在 iOS 设置里关闭。",
                       tone: .warning, systemImage: "bell.slash",
                       actionTitle: "打开 iOS 设置", action: openNotificationSettings)
        } else if enabled && system.canPost && system.allLocationsOff {
            PanelStrip("iOS 设置里关闭了本应用通知的所有显示位置。",
                       tone: .warning, systemImage: "bell.slash",
                       actionTitle: "打开 iOS 设置", action: openNotificationSettings)
        }
    }

    // MARK: Rows

    /// The glyph in the 28 pt icon column, then title and description on the text keyline, and
    /// the switch. The glyphs draw themselves with a small stagger, as a grid (BRIEF-UI addendum 3).
    private func kindRow(_ item: KindItem, index: Int) -> some View {
        let active = enabled && !denied
        return HStack(alignment: .center, spacing: PanelMetrics.controlGap) {
            HStack(alignment: .firstTextBaseline, spacing: PanelMetrics.iconGap) {
                StatusGlyph(item.glyph, size: min(glyphSize, Layout.iconGlyphCap), tint: CuvenColor.panelTextSecondary,
                            drawDelay: Double(index) * GlyphTiming.stagger)
                    .frame(width: PanelMetrics.iconColumn)
                    .cuvenCenterOnFirstLine(of: .body)
                PanelRowText(title: item.title, description: item.detail, hidesTextFromAccessibility: !denied)
            }
            .opacity(active ? 1 : 0.45)
            if denied {
                Text("已在 iOS 设置中关闭")
                    .font(.footnote)
                    .foregroundStyle(CuvenColor.panelTextTertiary)
                    .multilineTextAlignment(.trailing)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Toggle(isOn: kindBinding(item.kind)) { Text(item.title) }
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .tint(CuvenColor.panelToggle)
                    .disabled(!enabled || updating)
                    .accessibilityHint(enabled ? item.detail : Self.masterOffHint)
            }
        }
        .padding(.vertical, PanelMetrics.rowPaddingDouble)
        .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
        .accessibilityElement(children: denied ? .combine : .contain)
        .panelRow(leadingInset: PanelMetrics.textAfterIcon)
    }

    /// A row that shows an iOS setting and opens Cuven Solomon's page in iOS Settings.
    private func systemSettingRow(_ title: String, description: String, value: String) -> some View {
        PanelButtonRow(title, description: description, value: value, chevron: .external,
                       action: openNotificationSettings)
            .accessibilityHint("打开 iOS 设置中的通知设置")
    }

    private var previewsTitle: String {
        switch system.showPreviews {
        case .always: "始终"
        case .whenAuthenticated: "解锁时"
        case .never: "从不"
        @unknown default: "—"
        }
    }

    // MARK: Actions

    private var masterBinding: Binding<Bool> {
        Binding(
            get: { vpn.notificationPreferences.enabled },
            set: { isOn in
                if isOn && vpn.notificationSystemStatus.authorization == .notDetermined {
                    // Explain first; iOS asks only after 「继续」.
                    explainsPermission = true
                } else {
                    setEnabled(isOn)
                }
            }
        )
    }

    private func kindBinding(_ kind: StatusNoticeKind) -> Binding<Bool> {
        Binding(
            get: { !vpn.notificationPreferences.disabled.contains(kind) },
            set: { isOn in
                updating = true
                Task {
                    await vpn.setNotification(kind, enabled: isOn)
                    updating = false
                }
            }
        )
    }

    private func setEnabled(_ isOn: Bool) {
        updating = true
        Task {
            await vpn.setNotificationsEnabled(isOn)
            updating = false
        }
    }

    private func openNotificationSettings() {
        guard let url = URL(string: UIApplication.openNotificationSettingsURLString) else { return }
        openURL(url)
    }
}
