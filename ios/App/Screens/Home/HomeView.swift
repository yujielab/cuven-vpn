import NetworkExtension
import SwiftUI

// 主屏幕 (APP.md): the connection card (connect, and the one-line status), 12 pt, the current-server
// card (its sheet holds the server's details), and 「连接详情」, which pushes 监控. Before a scan, the
// connection card's pill is 扫描二维码 and one short line says what to scan. One readable column at
// every width.

struct HomeView: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter

    /// A connect or disconnect the user started, for haptics (GUIDELINES-UI §5.5).
    @State private var pendingAction: HomePendingAction?
    @State private var connectedFeedback = 0
    @State private var disconnectedFeedback = 0
    @State private var failedFeedback = 0

    var body: some View {
        ScrollView {
            connectionColumn
                .padding(.top, Space.xs)
                .padding(.bottom, Space.xl)
                .frame(maxWidth: Layout.readableWidth)
                .frame(maxWidth: .infinity)
        }
        .cuvenScreenMargins()
        .background(PageColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        // The tab bar names the page; the connection card is the focal point (VISUAL11 §3.1).
        .navigationTitle("")
        .navigationBarTitleDisplayMode(.inline)
        // Before the first scan the connection card's own 扫描二维码 is the one way in: no toolbar item at all,
        // so no empty capsule either.
        .modifier(ScanToolbar(shown: vpn.displayedServer != nil, button: scanButton))
        .navigationDestination(for: HomeRoute.self) { route in
            switch route {
            case .monitor: MonitorPage()
            }
        }
        .sensoryFeedback(.success, trigger: connectedFeedback)
        .sensoryFeedback(.impact(weight: .light), trigger: disconnectedFeedback)
        .sensoryFeedback(.error, trigger: failedFeedback)
        .onChange(of: vpn.status) { _, status in
            settlePendingAction(status: status)
        }
        .onChange(of: vpn.error) { _, error in
            guard error != nil, let pending = pendingAction, pending.action == .connect else { return }
            pendingAction = nil
            if pending.isRecent { failedFeedback += 1 }
        }
    }

    // MARK: Layout

    private var connectionColumn: some View {
        VStack(alignment: .leading, spacing: PageMetrics.cardGap) {
            HomeClock { now in
                ConnectionCard(now: now) { action in
                    perform(action)
                }
            }
            if let server = vpn.displayedServer {
                ServerSummaryCard(server: server)
                monitorLink
            } else if vpn.loaded {
                // The QR code is the only way in; say what it holds.
                PanelFootnote("扫描管理员给你的二维码。二维码就是密钥，别给别人看。")
            }
        }
    }

    /// Adds or replaces a server once one exists.
    private var scanButton: some View {
        Button {
            router.scan(.primary)
        } label: {
            Label("扫描二维码", systemImage: "qrcode.viewfinder")
        }
        .disabled(!vpn.canEdit)
        .accessibilityHint(vpn.editBlockReason ?? "")
        .accessibilityIdentifier("scan")
    }

    /// 连接详情 lives behind this one quiet link.
    private var monitorLink: some View {
        Button {
            router.showMonitor()
        } label: {
            PanelPillLabel("连接详情", systemImage: "waveform.path.ecg")
        }
        .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
        .accessibilityIdentifier("monitor")
    }

    // MARK: Actions and haptics

    private func perform(_ action: HeroConnectAction) {
        switch action {
        case .connect, .disconnect:
            pendingAction = HomePendingAction(action: action, since: Date())
        case .reload, .scan:
            pendingAction = nil
        }
        action.run(vpn: vpn, router: router)
    }

    /// Haptics only for actions the user started, and only when they finish soon after the tap
    /// (a disconnect the user cancelled in the confirmation never fires later).
    private func settlePendingAction(status: NEVPNStatus) {
        guard let pending = pendingAction else { return }
        guard pending.isRecent else {
            pendingAction = nil
            return
        }
        switch (pending.action, status) {
        case (.connect, .connected):
            pendingAction = nil
            connectedFeedback += 1
        case (.disconnect, .disconnected):
            pendingAction = nil
            disconnectedFeedback += 1
        default:
            break
        }
    }
}

// MARK: - Supporting views

/// Re-renders its content once a second while the tunnel is connected or reconnecting and the
/// scene is active (the uptime and the 8-second reconnect rule); otherwise it is static.
struct HomeClock<Content: View>: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.scenePhase) private var scenePhase
    @State private var now = Date()
    private let content: (Date) -> Content

    init(@ViewBuilder content: @escaping (Date) -> Content) {
        self.content = content
    }

    var body: some View {
        content(now)
            .task(id: ticking) {
                now = Date()
                guard ticking else { return }
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(1))
                    if Task.isCancelled { break }
                    now = Date()
                }
            }
    }

    private var ticking: Bool {
        scenePhase == .active && (vpn.status == .connected || vpn.status == .reasserting)
    }
}

/// The toolbar's 扫描二维码, present only while `shown`.
private struct ScanToolbar<Label: View>: ViewModifier {
    let shown: Bool
    let button: Label

    func body(content: Content) -> some View {
        if shown {
            content.toolbar {
                ToolbarItem(placement: .primaryAction) { button }
            }
        } else {
            content
        }
    }
}

/// A user-started connect or disconnect, for haptics.
private struct HomePendingAction {
    let action: HeroConnectAction
    let since: Date

    /// Connecting can take a while; anything later than this is not the tap's outcome.
    var isRecent: Bool { Date().timeIntervalSince(since) < 30 }
}
