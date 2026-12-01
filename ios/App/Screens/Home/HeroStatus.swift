import NetworkExtension
import SwiftUI
import UIKit

// The 连接 hero and its connect control (DESIGN-UI §2.1, with CRITIQUE-UI B4, I2, I5, I6 and I8
// applied). The state table lives in `VPNController.heroState(reassertingSince:now:)`; this file
// only draws it.

/// The hero block: the wordmark, the self-drawing status glyph with its halo, the status title
/// and subtitle (blur swap), the status pill and the live uptime. Everything is left-aligned on
/// the content edge.
struct HeroStatus: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @ScaledMetric(relativeTo: .largeTitle) private var glyphSize: CGFloat = 88
    @ScaledMetric(relativeTo: .footnote) private var logoSize: CGFloat = 20

    /// The clock for the uptime and for the 8-second reconnect rule. It ticks once a second only
    /// while the tunnel is connected or reconnecting and the scene is active; otherwise nothing
    /// in the hero changes over time.
    @State private var now = Date()

    var body: some View {
        let hero = vpn.heroState(reassertingSince: nil, now: now)
        let size = min(glyphSize, 120)
        VStack(alignment: .leading, spacing: 0) {
            wordmark
                .padding(.bottom, Space.xl)
            // The glyph keeps its identity across every state, so only a state change redraws
            // it; the halo sits behind it, centered, and never affects layout.
            StatusGlyph(hero.glyph, size: size, tint: CuvenColor.textPrimary, doneTint: CuvenColor.success)
                .background {
                    StatusGlyphHalo(isActive: hero.halo, size: size)
                }
                .padding(.bottom, Space.m)
            statusText(hero)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .task(id: ticking) { await tick() }
        .onChange(of: hero.title) { _, title in
            announce(title)
        }
    }

    // MARK: Parts

    private var wordmark: some View {
        HStack(spacing: Space.xs) {
            Image("SolomonLogo")
                .resizable()
                .interpolation(.high)
                .scaledToFit()
                .frame(width: min(logoSize, 28), height: min(logoSize, 28))
                .accessibilityHidden(true)
            Text(verbatim: "Cuven Solomon")
                .cuvenFont(.wordmark)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text(verbatim: "Cuven Solomon"))
    }

    private func statusText(_ hero: HeroState) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            // Old and new text overlap during the blur swap, so the block never grows mid-swap.
            ZStack(alignment: .topLeading) {
                Text(hero.title)
                    .cuvenFont(.display)
                    .foregroundStyle(CuvenColor.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                    .id(hero.title)
                    .transition(Motion.swap(reduceMotion))
            }
            .accessibilityAddTraits(.isHeader)
            if let subtitle = hero.subtitle {
                ZStack(alignment: .topLeading) {
                    Text(subtitle)
                        .font(.body)
                        .foregroundStyle(CuvenColor.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .id(subtitle)
                        .transition(Motion.swap(reduceMotion))
                }
                .padding(.top, Space.xxs)
            }
            statusRow(hero)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: hero.title)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: hero.subtitle)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: hero.pill)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private func statusRow(_ hero: HeroState) -> some View {
        let uptime = uptimeSeconds
        if hero.pill != nil || uptime != nil {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                if let pill = hero.pill {
                    ZStack(alignment: .leading) {
                        StatusPill(pill, tone: hero.tone)
                            .id(pill)
                            .transition(Motion.swap(reduceMotion))
                    }
                }
                if let uptime {
                    Text(verbatim: "运行时间 " + HeroUptime.text(seconds: uptime))
                        .font(.subheadline)
                        .foregroundStyle(CuvenColor.textSecondary)
                        .cuvenNumeric(Double(uptime))
                        .accessibilityAddTraits(.updatesFrequently)
                }
            }
            .padding(.top, Space.s)
        }
    }

    // MARK: Clock

    /// The uptime ticks only while it is visible.
    private var ticking: Bool {
        scenePhase == .active && (vpn.status == .connected || vpn.status == .reasserting)
    }

    /// Seconds since iOS reported the session connected, while connected.
    private var uptimeSeconds: Int? {
        guard vpn.status == .connected, let since = vpn.connectedDate else { return nil }
        return max(0, Int(now.timeIntervalSince(since)))
    }

    private func tick() async {
        now = Date()
        guard ticking else { return }
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(1))
            if Task.isCancelled { break }
            now = Date()
        }
    }

    /// The glyph is hidden from VoiceOver, so a state change is announced once, by its title.
    private func announce(_ title: String) {
        guard UIAccessibility.isVoiceOverRunning else { return }
        UIAccessibility.post(notification: .announcement, argument: title)
    }
}

/// 「H:MM:SS」, or 「N 天 H:MM:SS」 past 24 hours.
enum HeroUptime {
    static func text(seconds: Int) -> String {
        let total = max(0, seconds)
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let minutes = (total % 3_600) / 60
        let secs = total % 60
        let clock = "\(hours):\(twoDigits(minutes)):\(twoDigits(secs))"
        return days > 0 ? "\(days) 天 \(clock)" : clock
    }

    private static func twoDigits(_ value: Int) -> String {
        value < 10 ? "0\(value)" : "\(value)"
    }
}

// MARK: - Connect control

/// What the connect control does when tapped.
enum HeroConnectAction: Equatable {
    case reload
    case disconnect
    case scan
    case connect
}

/// The connect control (DESIGN-UI §2.1 table): one full-width glass capsule whose glyph and label
/// change together with the StatusGlyph choreography. Prominent glass tinted with the accent when
/// it offers 连接 or 扫描二维码; plain glass with critical text for 断开连接. The glyph sits in a
/// fixed box and the label blur-swaps, so the control never changes size. A disabled control
/// shows its reason under it and as its VoiceOver hint.
struct HeroConnectControl: View {
    let perform: (HeroConnectAction) -> Void

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .headline) private var glyphBox: CGFloat = 20

    init(perform: @escaping (HeroConnectAction) -> Void) {
        self.perform = perform
    }

    var body: some View {
        let model = HeroConnectModel.make(vpn)
        VStack(alignment: .leading, spacing: Space.xs) {
            Button {
                perform(model.action)
            } label: {
                label(model)
            }
            .buttonStyle(CuvenGlassButtonStyle(prominent: model.style == .prominent,
                                               tint: model.style == .prominent ? CuvenColor.accent : nil))
            .controlSize(.extraLarge)
            .disabled(!model.enabled)
            .accessibilityHint(model.reason ?? "")

            if let footnote = model.footnote {
                Text(footnote)
                    .cuvenFont(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, Space.xs)
                    .id(footnote)
                    .transition(.opacity)
            }
        }
        .frame(maxWidth: 420, alignment: .leading)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.footnote)
    }

    private func label(_ model: HeroConnectModel) -> some View {
        let color = model.style.labelColor
        return HStack(spacing: Space.xs) {
            StatusGlyph(model.glyph, size: min(glyphBox, 28), tint: color)
            ZStack {
                Text(model.label)
                    .lineLimit(2)
                    .id(model.label)
                    .transition(Motion.swap(reduceMotion))
            }
        }
        .font(.headline)
        .foregroundStyle(color)
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity, minHeight: 30)
        .contentShape(Capsule())
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.label)
    }
}

/// The connect control for a controller state: the same decision tree as the original main
/// button, plus glyph, style, reason and footnote.
private struct HeroConnectModel {
    enum Style: Equatable {
        /// Accent-tinted prominent glass: 连接, 保存并连接, 扫描二维码.
        case prominent
        /// Plain glass with critical text: 断开连接.
        case critical
        /// Plain glass: 重新读取配置.
        case plain

        var labelColor: Color {
            switch self {
            case .prominent: CuvenColor.onAccent
            case .critical: CuvenColor.criticalText
            case .plain: CuvenColor.textPrimary
            }
        }
    }

    let action: HeroConnectAction
    let label: String
    let glyph: GlyphState
    let style: Style
    let enabled: Bool
    /// Why the control is disabled, or nil.
    let reason: String?

    /// The caption under the control: the reason while disabled, else the controller's hint
    /// (始终开启 · 断开前会确认, or 断开后暂停自动连接).
    var footnote: String?

    @MainActor
    static func make(_ vpn: VPNController) -> HeroConnectModel {
        // While saving or reading, the label stays and the glyph shows progress, so nothing jumps.
        let working = vpn.busy || vpn.reloading || vpn.status == .disconnecting
        var model: HeroConnectModel
        if !vpn.loaded && !vpn.busy {
            model = HeroConnectModel(action: .reload, label: "重新读取配置", glyph: .failed, style: .plain,
                                     enabled: true, reason: nil)
        } else if vpn.tunnelRunning {
            let enabled = vpn.canStop
            let glyph: GlyphState = vpn.status == .connected && !working ? .done : .progress(nil)
            model = HeroConnectModel(action: .disconnect, label: "断开连接", glyph: glyph, style: .critical,
                                     enabled: enabled, reason: enabled ? nil : stopBlockReason(vpn))
        } else if vpn.server == nil {
            let enabled = vpn.canEdit
            model = HeroConnectModel(action: .scan, label: "扫描二维码", glyph: working ? .progress(nil) : .idle,
                                     style: .prominent, enabled: enabled, reason: enabled ? nil : vpn.editBlockReason)
        } else {
            let enabled = vpn.canStart
            model = HeroConnectModel(action: .connect, label: vpn.hasUnsavedChanges ? "保存并连接" : "连接",
                                     glyph: working ? .progress(nil) : .idle, style: .prominent,
                                     enabled: enabled, reason: enabled ? nil : vpn.startBlockReason)
        }
        model.footnote = model.enabled ? vpn.connectFootnote : model.reason
        return model
    }

    /// Why 断开连接 is disabled: the controller is saving, applying or reading.
    @MainActor
    private static func stopBlockReason(_ vpn: VPNController) -> String? {
        if vpn.applyingSettings { return "正在应用设置…" }
        if vpn.busy { return "正在保存…" }
        if vpn.reloading { return "正在读取 VPN 配置…" }
        return nil
    }
}
