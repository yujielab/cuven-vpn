import NetworkExtension
import SwiftUI

// The connect control (DESIGN-UI §2.1 table, SPEC-UI §7.4 decision tree, GUIDELINES-UI §2.3 and
// §4.5): the one prominent control of 连接. Prominent glass tinted with the accent when it offers
// 连接 / 保存并连接 / 扫描二维码; plain glass with critical text for 断开连接; plain glass for
// 重新读取配置. Its glyph follows the hero's StatusGlyph choreography in a fixed box and its label
// blur-swaps, so the capsule never changes size. A disabled control shows why under it (on K1, 8 pt
// below, in the reason style) and as its VoiceOver hint. Disconnecting with 始终开启 saved is
// confirmed by a dialog anchored to this control (GUIDELINES-UI §6.3).

/// What the connect control does when tapped.
enum HeroConnectAction: Equatable {
    case reload
    case disconnect
    case scan
    case connect
}

extension HeroConnectAction {
    /// The default behaviour of each action. Disconnecting goes through the router, which asks
    /// for confirmation first when 始终开启 is saved.
    @MainActor
    func run(vpn: VPNController, router: AppRouter) {
        switch self {
        case .reload:
            Task { await vpn.load() }
        case .disconnect:
            router.requestDisconnect()
        case .scan:
            router.scan(.primary)
        case .connect:
            Task { await vpn.save(connect: true) }
        }
    }
}

/// The connect control. Without `perform` it runs `HeroConnectAction.run(vpn:router:)`.
struct HeroConnectControl: View {
    private let hero: HeroState?
    private let perform: ((HeroConnectAction) -> Void)?

    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .headline) private var glyphBox: CGFloat = 20

    /// - Parameters:
    ///   - hero: the hero state whose glyph the control follows; nil reads it from the controller.
    ///   - perform: handles a tap; nil runs the default action.
    init(hero: HeroState? = nil, perform: ((HeroConnectAction) -> Void)? = nil) {
        self.hero = hero
        self.perform = perform
    }

    var body: some View {
        let heroGlyph = (hero ?? vpn.heroState(reassertingSince: nil)).glyph
        let model = HeroConnectModel.make(vpn, heroGlyph: heroGlyph)
        // Read in body, so the observable router redraws this view when the request arrives.
        let isConfirmingDisconnect = router.confirmsDisconnect
        let confirmsDisconnect = Binding(get: { isConfirmingDisconnect },
                                         set: { [router] in router.confirmsDisconnect = $0 })
        VStack(alignment: .leading, spacing: Space.xs) {
            Button {
                tap(model.action)
            } label: {
                label(model)
            }
            .buttonStyle(CuvenGlassButtonStyle(prominent: model.style == .prominent,
                                               tint: model.style == .prominent ? CuvenColor.accent : nil))
            .controlSize(.extraLarge)
            .disabled(!model.enabled)
            .accessibilityHint(model.enabled ? "" : (model.footnote ?? ""))
            .accessibilityIdentifier("connect")
            // Only this control asks for the always-on confirmation (AppRouter.requestDisconnect),
            // so the dialog originates from it.
            .confirmationDialog("断开并关闭始终开启？", isPresented: confirmsDisconnect,
                                titleVisibility: .visible) {
                Button("断开", role: .destructive) {
                    Task { await vpn.disconnect() }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("断开连接会关闭「始终开启」。之后流量不经 VPN 直接发出，网站和所在网络会看到你的真实 IP 地址。需要时可重新开启。")
            }

            if let footnote = model.footnote {
                // The reason style (GUIDELINES-UI §4.2): footnote, secondary, full opacity, on K1.
                Text(footnote)
                    .cuvenFont(.reason)
                    .fixedSize(horizontal: false, vertical: true)
                    .id(footnote)
                    .transition(.opacity)
                    .accessibilityHidden(!model.enabled)
            }
        }
        .frame(maxWidth: HeroMetrics.controlMaxWidth, alignment: .leading)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.footnote)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.style)
    }

    private func label(_ model: HeroConnectModel) -> some View {
        HStack(spacing: Space.xs) {
            // Fixed glyph box: the label can change length without moving the glyph's center
            // off the label's optical center by more than the text difference.
            StatusGlyph(model.glyph, size: min(glyphBox, HeroMetrics.controlGlyphCap), tint: model.style.glyphColor)
            ZStack {
                Text(model.title)
                    .lineLimit(2)
                    .id(model.title)
                    .transition(Motion.swap(reduceMotion))
            }
        }
        .font(.headline)
        .foregroundStyle(model.style.labelColor)
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity, minHeight: HeroMetrics.controlLabelMinHeight)
        .contentShape(Capsule())
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.title)
    }

    private func tap(_ action: HeroConnectAction) {
        if let perform {
            perform(action)
        } else {
            action.run(vpn: vpn, router: router)
        }
    }
}

/// The connect control for a controller state (SPEC-UI §7.4, first match wins).
struct HeroConnectModel: Equatable {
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

        /// The glyph stays neutral (BRIEF-UI addendum 3: no colour flashes); on the accent fill
        /// it takes the label color so it stays legible.
        var glyphColor: Color {
            switch self {
            case .prominent: CuvenColor.onAccent
            case .critical, .plain: CuvenColor.textSecondary
            }
        }
    }

    let action: HeroConnectAction
    let title: String
    let glyph: GlyphState
    let style: Style
    let enabled: Bool
    /// The line under the control: the reason while disabled, else a hint such as
    /// 「始终开启 · 断开前会确认」.
    let footnote: String?

    @MainActor
    static func make(_ vpn: VPNController, heroGlyph: GlyphState) -> HeroConnectModel {
        // While saving or reading, the label stays and the glyph shows progress, so nothing jumps.
        let working = vpn.busy || vpn.reloading
        if !vpn.loaded && !vpn.busy {
            return HeroConnectModel(action: .reload, title: "重新读取配置", glyph: .failed, style: .plain,
                                    enabled: true, footnote: nil)
        }
        if vpn.tunnelRunning {
            let enabled = vpn.canStop
            let footnote: String?
            if !enabled {
                footnote = stopBlockReason(vpn)
            } else if vpn.savedAlwaysOn {
                footnote = "始终开启 · 断开前会确认"
            } else if pausesAutoConnectOnDisconnect(vpn) {
                footnote = "断开后暂停自动连接"
            } else {
                footnote = nil
            }
            return HeroConnectModel(action: .disconnect, title: "断开连接",
                                    glyph: working ? .progress(nil) : heroGlyph, style: .critical,
                                    enabled: enabled, footnote: footnote)
        }
        if vpn.server == nil {
            let enabled = vpn.canEdit
            return HeroConnectModel(action: .scan, title: "扫描二维码", glyph: working ? .progress(nil) : .idle,
                                    style: .prominent, enabled: enabled,
                                    footnote: enabled ? nil : vpn.editBlockReason)
        }
        let enabled = vpn.canStart
        let settling = working || vpn.status == .disconnecting
        return HeroConnectModel(action: .connect, title: vpn.canSave ? "保存并连接" : "连接",
                                glyph: settling ? .progress(nil) : .idle, style: .prominent,
                                enabled: enabled, footnote: enabled ? nil : vpn.startBlockReason)
    }

    /// The saved configuration connects on demand, so a manual disconnect pauses it.
    @MainActor
    private static func pausesAutoConnectOnDisconnect(_ vpn: VPNController) -> Bool {
        vpn.configuredProfile?.connectsOnDemand == true && !vpn.autoConnectPaused && !vpn.savedAlwaysOn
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
