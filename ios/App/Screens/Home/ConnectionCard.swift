import NetworkExtension
import SwiftUI
import UIKit

// 主屏幕's connection area (SPEC11 §1, VISUAL11 §3.1): one card of fixed geometry in every state —
// a 44 pt status avatar, the state word over one line, an inline strip for callouts when needed,
// and a row of 50 pt pills. The state table lives in `VPNController.heroState` and
// `HeroConnectModel`; this file only draws it, so every behaviour of the former hero stays: the
// actions, the disabled reasons, the always-on disconnect confirmation anchored to its control,
// the callouts (始终开启已暂停 with 恢复, errors, notices), the haptics and the announcements.

/// What the avatar and the title show for a state (VISUAL11 §3.1 table). Pure, so the mapping is
/// tested without views: 未连接 is neutral, never red; red means a failure.
struct ConnectionAppearance: Equatable {
    enum Tone: Equatable {
        case neutral, success, warning, critical
    }

    enum Symbol: Equatable {
        /// A small spinner instead of a symbol (connecting, applying, reading).
        case progress
        case system(String)
    }

    let tone: Tone
    let symbol: Symbol
    let title: String
    let subtitle: String?

    /// - Parameters:
    ///   - hero: the controller's state for the hero.
    ///   - kind: which row of the table it is, from the controller's flags.
    static func make(hero: HeroState, kind: Kind, serverName: String?) -> ConnectionAppearance {
        switch kind {
        case .reading:
            return ConnectionAppearance(tone: .neutral, symbol: .progress, title: hero.title, subtitle: hero.subtitle)
        case .unreadable:
            return ConnectionAppearance(tone: .critical, symbol: .system("xmark.shield"), title: hero.title,
                                        subtitle: hero.subtitle)
        case .applying:
            return ConnectionAppearance(tone: .neutral, symbol: .progress, title: hero.title, subtitle: hero.subtitle)
        case .noServer:
            return ConnectionAppearance(tone: .neutral, symbol: .system("qrcode"), title: "尚未添加服务器",
                                        subtitle: "扫描服务器二维码即可开始")
        case .connected:
            // The subtitle is the uptime, drawn by the card.
            return ConnectionAppearance(tone: .success, symbol: .system("checkmark.shield.fill"), title: hero.title,
                                        subtitle: nil)
        case .connecting:
            return ConnectionAppearance(tone: .neutral, symbol: .progress, title: "正在连接…",
                                        subtitle: serverName ?? hero.subtitle)
        case .reconnecting:
            // Fail-closed: traffic is blocked meanwhile, and the subtitle says so.
            return ConnectionAppearance(tone: .warning, symbol: .system("exclamationmark.shield"), title: hero.title,
                                        subtitle: hero.subtitle)
        case .disconnecting:
            return ConnectionAppearance(tone: .neutral, symbol: .progress, title: hero.title, subtitle: nil)
        case .paused:
            // The warning strip below carries the explanation and 恢复.
            return ConnectionAppearance(tone: .neutral, symbol: .system("pause.circle"), title: "未连接",
                                        subtitle: "始终开启已暂停")
        case .failed:
            return ConnectionAppearance(tone: .critical, symbol: .system("xmark.shield"), title: "连接失败",
                                        subtitle: hero.subtitle)
        case .waiting:
            return ConnectionAppearance(tone: .neutral, symbol: .system("shield"), title: hero.title,
                                        subtitle: hero.subtitle)
        case .disconnected:
            return ConnectionAppearance(tone: .neutral, symbol: .system("shield.slash"), title: "未连接",
                                        subtitle: hero.subtitle)
        }
    }

    /// The rows of the table, in the controller's order of precedence.
    enum Kind: Equatable {
        case reading, unreadable, applying, noServer, connected, connecting, reconnecting, disconnecting
        case paused, failed, waiting, disconnected

        static func make(loaded: Bool, busy: Bool, applying: Bool, hasServer: Bool, status: NEVPNStatus,
                         paused: Bool, failed: Bool, waiting: Bool) -> Kind {
            if !loaded { return busy ? .reading : .unreadable }
            if applying { return .applying }
            if !hasServer { return .noServer }
            switch status {
            case .connected: return .connected
            case .connecting: return .connecting
            case .reasserting: return .reconnecting
            case .disconnecting: return .disconnecting
            default: break
            }
            if paused { return .paused }
            if failed { return .failed }
            if waiting { return .waiting }
            return .disconnected
        }
    }
}

struct ConnectionCard: View {
    let now: Date
    /// Called for the card's main action, so the page can tie haptics to it.
    let perform: (HeroConnectAction) -> Void

    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// A server name that reads like an address is hidden while the screen is recorded (DESIGN13 H3).
    @SceneRedaction private var redaction
    @ScaledMetric(relativeTo: .title3) private var avatarSize: CGFloat = PageMetrics.avatar
    @ScaledMetric(relativeTo: .title3) private var symbolSize: CGFloat = 20
    @State private var showsErrorDetail = false
    /// The core's IP-freeze mark, read once a minute while the card shows a connected tunnel in the
    /// foreground; not kept.
    @State private var serverIPBlocked = false
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        let hero = vpn.heroState(reassertingSince: nil, now: now)
        let kind = ConnectionAppearance.Kind.make(
            loaded: vpn.loaded, busy: vpn.busy, applying: vpn.applyingSettings, hasServer: vpn.server != nil,
            status: vpn.status, paused: vpn.alwaysOnPaused, failed: vpn.error != nil, waiting: vpn.savedAlwaysOn
        )
        let look = ConnectionAppearance.make(hero: hero, kind: kind, serverName: shownServerName)
        let model = HeroConnectModel.make(vpn, heroGlyph: hero.glyph)
        let strips = stripKey(kind: kind, hero: hero, model: model)
        VStack(alignment: .leading, spacing: 0) {
            header(look, kind: kind)
            stripsView(strips)
            actions(model, kind: kind)
                .padding(.top, Space.m)
        }
        .pageCard(stroke: kind == .connected ? CuvenColor.success.opacity(0.4) : nil)
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: kind == .connected)
        .onChange(of: look.title) { _, title in
            announce(title)
        }
        .task(id: scenePhase == .active && vpn.status == .connected) {
            await watchServerIP(active: scenePhase == .active && vpn.status == .connected)
        }
    }

    /// Reads the mark now and every minute while `active`; clears it otherwise.
    private func watchServerIP(active: Bool) async {
        guard active else {
            serverIPBlocked = false
            return
        }
        while !Task.isCancelled {
            let outcome = await vpn.providerRequest(TunnelStatsSnapshot.messageData, timeout: .seconds(2))
            if case .snapshot(let snapshot) = StatsReply.classify(outcome) {
                serverIPBlocked = snapshot.serverIPLikelyBlocked == true
            }
            try? await Task.sleep(for: .seconds(60))
        }
    }

    // MARK: Header

    private func header(_ look: ConnectionAppearance, kind: ConnectionAppearance.Kind) -> some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.s))
            : AnyLayout(HStackLayout(alignment: .center, spacing: Space.s))
        return layout {
            avatar(look)
            VStack(alignment: .leading, spacing: Space.hair) {
                ZStack(alignment: .leading) {
                    Text(look.title)
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(PageColor.text)
                        .fixedSize(horizontal: false, vertical: true)
                        .id(look.title)
                        .transition(.opacity)
                }
                .accessibilityAddTraits(.isHeader)
                subtitle(look, kind: kind)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: look.title)
            .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: look.subtitle)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text(spokenSummary(look, kind: kind)))
    }

    private func avatar(_ look: ConnectionAppearance) -> some View {
        let size = min(avatarSize, 64)
        return ZStack {
            Circle()
                .fill(avatarFill(look.tone))
            switch look.symbol {
            case .progress:
                ProgressView()
                    .controlSize(.small)
                    .tint(PageColor.textSecondary)
            case .system(let name):
                Image(systemName: name)
                    .font(.system(size: min(symbolSize, 28), weight: .medium))
                    .foregroundStyle(avatarGlyph(look.tone))
                    .id(name)
                    .transition(.opacity)
            }
        }
        .frame(width: size, height: size)
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: look.symbol)
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: look.tone)
        .accessibilityHidden(true)
    }

    @ViewBuilder
    private func subtitle(_ look: ConnectionAppearance, kind: ConnectionAppearance.Kind) -> some View {
        if kind == .connected, let seconds = HeroUptime.seconds(vpn: vpn, now: now) {
            HStack(spacing: 0) {
                Text("连接时长 ")
                TickText(HeroUptime.text(seconds: seconds))
            }
            .font(.subheadline)
            .foregroundStyle(PageColor.textSecondary)
            .accessibilityAddTraits(.updatesFrequently)
        } else if kind == .failed, let text = look.subtitle {
            // One line; the full reason is one tap away (VISUAL11 M3).
            HStack(alignment: .firstTextBaseline, spacing: Space.xxs) {
                Text(text)
                    .font(.subheadline)
                    .foregroundStyle(PageColor.textSecondary)
                    .lineLimit(dynamicTypeSize.isAccessibilitySize ? nil : 1)
                Button {
                    showsErrorDetail = true
                } label: {
                    Image(systemName: "info.circle")
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                        .frame(minWidth: Layout.minTapTarget, minHeight: Layout.minTapTarget / 2)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("失败原因")
                .popover(isPresented: $showsErrorDetail) {
                    Text(text)
                        .font(.subheadline)
                        .foregroundStyle(PageColor.text)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(Space.m)
                        .frame(idealWidth: 300)
                        .presentationCompactAdaptation(.popover)
                }
            }
        } else if let text = look.subtitle {
            Text(text)
                .font(.subheadline)
                .foregroundStyle(PageColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .id(text)
                .transition(.opacity)
        }
    }

    private func avatarFill(_ tone: ConnectionAppearance.Tone) -> Color {
        switch tone {
        case .neutral: PageColor.inner
        case .success: CuvenColor.successBG
        case .warning: PageColor.warningTint
        case .critical: CuvenColor.criticalBG
        }
    }

    private func avatarGlyph(_ tone: ConnectionAppearance.Tone) -> Color {
        switch tone {
        case .neutral: PageColor.textSecondary
        case .success: CuvenColor.success
        case .warning: PageColor.warningText
        case .critical: CuvenColor.criticalText
        }
    }

    private var shownServerName: String? {
        vpn.displayedServer.map { redaction.serverName($0.displayName) }
    }

    /// 「已连接，服务器 X，连接时长 0:12:34」: one element; the pills are separate.
    private func spokenSummary(_ look: ConnectionAppearance, kind: ConnectionAppearance.Kind) -> String {
        var parts = [look.title]
        if kind == .connected {
            if let name = shownServerName { parts.append("服务器 \(name)") }
            if let seconds = HeroUptime.seconds(vpn: vpn, now: now) {
                parts.append("连接时长 \(HeroUptime.text(seconds: seconds))")
            }
        } else if let subtitle = look.subtitle {
            parts.append(subtitle)
        }
        return parts.joined(separator: "，")
    }

    // MARK: Strips

    private func stripKey(kind: ConnectionAppearance.Kind, hero: HeroState, model: HeroConnectModel) -> ConnectionStrips {
        // The error shows in the subtitle when the state is 连接失败; elsewhere (an error while
        // connected, for example) as a strip.
        let error = vpn.loaded && kind != .failed && kind != .unreadable ? vpn.error : nil
        // A change the connect control cannot save (it offers 断开连接 while the tunnel runs).
        let pendingSave = vpn.canSave && model.action != .connect
        return ConnectionStrips(paused: vpn.alwaysOnPaused, error: error, notice: vpn.notice,
                                serverIPBlocked: kind == .connected && serverIPBlocked,
                                pendingSave: pendingSave ? (vpn.hasUnsavedChanges ? "有未保存的更改" : "已暂停自动连接") : nil)
    }

    private func stripsView(_ strips: ConnectionStrips) -> some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            if strips.paused {
                PageStrip(
                    text: "始终开启已暂停：iOS 关闭了按需连接，例如在“设置”中断开了 VPN。恢复前 Cuven Solomon 不会自动连接，断开时流量不经 VPN 直接发出。",
                    tone: .warning, systemImage: "pause.fill",
                    actionTitle: vpn.canResume ? "恢复" : nil,
                    action: vpn.canResume ? { Task { await vpn.resumeOnDemand() } } : nil
                )
                .transition(stripTransition)
            }
            if let error = strips.error {
                PageStrip(text: error, tone: .critical, systemImage: "xmark.octagon")
                    .accessibilityAddTraits(.updatesFrequently)
                    .transition(stripTransition)
            }
            if strips.serverIPBlocked {
                PageStrip(text: TunnelStatsSnapshot.serverIPBlockedText, tone: .warning,
                          systemImage: "exclamationmark.triangle")
                    .transition(stripTransition)
            }
            if let notice = strips.notice {
                PageStrip(text: notice, tone: .accent, systemImage: "info.circle", actionTitle: "知道了") {
                    vpn.dismissNotice()
                }
                .transition(stripTransition)
            }
            if let pending = strips.pendingSave {
                PageStrip(text: pending, tone: .neutral, systemImage: "square.and.arrow.down",
                          actionTitle: vpn.saveTitle) {
                    Task { await vpn.save(connect: false) }
                }
                .transition(stripTransition)
            }
        }
        .padding(.top, strips.isEmpty ? 0 : Space.m)
        .animation(PageMotion.adaptive(PageMotion.expand, reduceMotion), value: strips)
    }

    private var stripTransition: AnyTransition {
        reduceMotion ? .opacity : .opacity.combined(with: .move(edge: .top))
    }

    // MARK: Actions

    private func actions(_ model: HeroConnectModel, kind: ConnectionAppearance.Kind) -> some View {
        // Read in body, so the observable router redraws this view when the request arrives.
        let isConfirmingDisconnect = router.confirmsDisconnect
        let confirmsDisconnect = Binding(get: { isConfirmingDisconnect },
                                         set: { [router] in router.confirmsDisconnect = $0 })
        let retry = kind == .failed && model.action == .connect && !vpn.canSave
        return VStack(alignment: .leading, spacing: Space.xs) {
            Button {
                perform(model.action)
            } label: {
                PanelPillLabel(retry ? "重试" : model.title, systemImage: actionSymbol(model, retry: retry))
            }
            .buttonStyle(PagePillStyle(kind: model.style == .prominent && !retry ? .primary : .secondary))
            .disabled(!model.enabled)
            .accessibilityHint(model.enabled ? "" : (model.footnote ?? ""))
            .accessibilityIdentifier("connect")
            // Only this control asks for the always-on confirmation (AppRouter.requestDisconnect),
            // so the dialog originates from it.
            .confirmationDialog("断开并关闭始终开启？", isPresented: confirmsDisconnect, titleVisibility: .visible) {
                Button("断开", role: .destructive) {
                    Task { await vpn.disconnect() }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("断开连接会关闭「始终开启」。之后流量不经 VPN 直接发出，网站和所在网络会看到你的真实 IP 地址。需要时可重新开启。")
            }
            if let footnote = model.footnote {
                Text(footnote)
                    .font(.footnote)
                    .foregroundStyle(PageColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, PanelMetrics.cardPadding)
                    .id(footnote)
                    .transition(.opacity)
                    .accessibilityHidden(!model.enabled)
            }
        }
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: model.footnote)
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: model.title)
    }

    private func actionSymbol(_ model: HeroConnectModel, retry: Bool) -> String? {
        if retry { return "arrow.clockwise" }
        switch model.action {
        case .scan: return "qrcode.viewfinder"
        case .reload: return "arrow.clockwise"
        case .connect, .disconnect: return nil
        }
    }

    /// The card's state is read once, by its title, when it changes.
    private func announce(_ title: String) {
        guard UIAccessibility.isVoiceOverRunning else { return }
        UIAccessibility.post(notification: .announcement, argument: title)
    }
}

/// The strips the card shows, so insertions and removals animate together.
private struct ConnectionStrips: Equatable {
    let paused: Bool
    let error: String?
    let notice: String?
    /// The core's IP-freeze mark, while connected.
    let serverIPBlocked: Bool
    /// 「有未保存的更改」 with the save action, while the connect control offers 断开连接.
    let pendingSave: String?

    var isEmpty: Bool { !paused && error == nil && notice == nil && pendingSave == nil && !serverIPBlocked }
}
