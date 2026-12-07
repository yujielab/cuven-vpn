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
            KindItem(kind: .reconnecting, title: "正在重新连接", detail: "连接中断超过 8 秒时提醒", glyph: .progress(nil)),
            KindItem(kind: .blocking, title: "断网保护拦截", detail: "中断超过 40 秒、流量被拦截时提醒", glyph: .blocked),
            KindItem(kind: .restored, title: "已恢复连接", detail: "发过中断提醒后，恢复时静默更新", glyph: .done),
            KindItem(kind: .unexpectedStop, title: "意外断开", detail: "iOS 或其他 VPN 结束连接时提醒", glyph: .failed),
            KindItem(kind: .alwaysOnPaused, title: "始终开启已暂停", detail: "VPN 在 Cuven Solomon 之外被断开时提醒", glyph: .paused),
            KindItem(kind: .startFailed, title: "连接失败", detail: "自动连接因配置、密钥或服务器问题失败时提醒", glyph: .failed),
            KindItem(kind: .localNetwork, title: "局域网可能绕过 VPN", detail: "允许局域网访问时，Wi-Fi 把公网地址当作局域网时提醒", glyph: .blocked),
        ]
        if CoreFeatures.tcpFallback {
            kinds.append(KindItem(kind: .tcpFallback, title: "TCP 备用通道", detail: "网络限制 UDP、改用 TCP 时静默提醒（优先 TCP 时不提醒）", glyph: .done))
        }
        return kinds
    }()

    private static let masterOffHint = "先开启「状态通知」。"

    var body: some View {
        PanelPage("通知", description: "连接出现问题时提醒你，即使应用没有打开。") {
            systemBanner
            if vpn.mirroredChangesAwaitReconnect {
                MirroredChangesCallout()
            }
        } content: {
            PanelCard {
                PanelToggleRow(
                    "状态通知",
                    description: "即使 Cuven Solomon 没有打开，也会在连接出现问题时提醒你。",
                    isOn: masterBinding,
                    lock: updating ? .busy : .none
                )
            }
            PanelSection("提醒类型", footnote: "同一时间只保留一条 Cuven Solomon 状态通知，状态变化时原地更新，连接恢复后自动清除。短暂中断不会提醒，频繁中断时后续更新改为静默。") {
                PanelCard {
                    ForEach(Array(Self.kinds.enumerated()), id: \.element.kind) { index, item in
                        kindRow(item, index: index)
                    }
                }
            }
            PanelSection("锁屏与隐私", footnote: "通知由本机的隧道扩展生成，不经过推送服务或任何服务器，内容不含服务器地址、名称或密钥。") {
                PanelCard {
                    systemSettingRow("锁屏预览", description: "建议选「解锁时」：锁屏只显示「状态有更新」。", value: previewsTitle)
                    if system.timeSensitive != .notSupported {
                        systemSettingRow("时间敏感通知", description: "断开后流量不经 VPN 时，可在专注模式下仍然提醒。",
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
        let explanation = "VPN 中断、拦截流量或在 Cuven Solomon 之外被断开时，Cuven Solomon 会发送本机通知提醒你，即使应用没有打开。通知只含通用文字。接下来 iOS 会请求你的许可。"
        guard system.showPreviews == .always else { return explanation }
        return explanation + "建议在 iOS 设置中把“显示预览”设为“解锁时”，锁屏只显示“状态有更新”。"
    }

    // MARK: State

    private var system: NotificationSystemStatus { vpn.notificationSystemStatus }
    private var enabled: Bool { vpn.notificationPreferences.enabled }
    private var denied: Bool { system.authorization == .denied }

    // MARK: Banners

    @ViewBuilder
    private var systemBanner: some View {
        if denied {
            PanelStrip("通知已在系统设置中关闭。打开后，Cuven Solomon 会按下面的设置提醒你。",
                       tone: .warning, systemImage: "bell.slash",
                       actionTitle: "打开系统设置", action: openNotificationSettings)
        } else if enabled && system.canPost && system.allLocationsOff {
            PanelStrip("iOS 设置中关闭了 Cuven Solomon 通知的所有显示位置。",
                       tone: .warning, systemImage: "bell.slash",
                       actionTitle: "打开系统设置", action: openNotificationSettings)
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
                Text("已在系统设置中关闭")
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
            .accessibilityHint("在 iOS 设置中打开 Cuven Solomon 的通知设置。")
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
