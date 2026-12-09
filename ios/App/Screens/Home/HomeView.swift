import NetworkExtension
import SwiftUI

// 主屏幕 (SPEC11 §1, VISUAL11 §3.1): the connection card, 12 pt, the current-server card (its sheet
// holds the server list), 32 pt, then the speed test (figures 1 and 2 in one card) with
// 「滑动以启动」 pinned above the tab bar on the canvas. Wide (two measured columns): connection and
// server on the left, the speed test on the right with the slider at the bottom of that column.
// The switch is an AnyLayout, so the cards keep their state when the window folds or rotates.
// The protection summary and the facts of this connection live in 诊断与安全 › 监控, which keeps
// this page calm.

struct HomeView: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    /// Minimum width of one column, scaled with the text size (GUIDELINES-UI §1.2 twoColumnMin).
    @ScaledMetric(relativeTo: .body) private var columnMin: CGFloat = Layout.columnMinWidth
    /// The content width, measured once per layout pass (CRITIQUE-UI B2).
    @State private var contentWidth: CGFloat = 0

    /// A connect or disconnect the user started, for haptics (GUIDELINES-UI §5.5).
    @State private var pendingAction: HomePendingAction?
    @State private var connectedFeedback = 0
    @State private var disconnectedFeedback = 0
    @State private var failedFeedback = 0

    private var twoColumns: Bool {
        CuvenColumns.isTwoColumn(width: contentWidth, columnMin: columnMin, dynamicTypeSize: dynamicTypeSize)
    }

    var body: some View {
        ScrollView {
            columns
                .padding(.top, Space.xs)
                .padding(.bottom, Space.xl)
                .frame(maxWidth: Layout.dashboardWidth)
                .cuvenReadWidth($contentWidth)
                .frame(maxWidth: .infinity)
        }
        .cuvenScreenMargins()
        .background(PageColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if !twoColumns {
                pinnedSlider
            }
        }
        // The tab bar names the page; the connection card is the focal point (VISUAL11 §3.1).
        .navigationTitle("")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    router.scan(.primary)
                } label: {
                    Label("扫描二维码", systemImage: "qrcode.viewfinder")
                }
                .disabled(!vpn.canEdit)
                .accessibilityHint(vpn.editBlockReason ?? "")
                .accessibilityIdentifier("scan")
            }
        }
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

    private var columns: some View {
        let layout = twoColumns
            ? AnyLayout(HStackLayout(alignment: .top, spacing: Layout.columnGap))
            : AnyLayout(VStackLayout(alignment: .leading, spacing: PageMetrics.blockGap))
        return layout {
            connectionColumn
                .frame(maxWidth: .infinity, alignment: .topLeading)
            VStack(alignment: .leading, spacing: Space.m) {
                HomeSpeedTestCard()
                if twoColumns {
                    HomeSpeedSlider()
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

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
                PanelFootnote("支持 Cuven Solomon（CUVEN1）和 Cuven Rome（ROME1）二维码，也可以从照片或截图识别。Cuven 没有账号和文本输入；二维码含连接密钥，请像密码一样保管。")
            }
        }
    }

    /// 监控 lives behind this one quiet link.
    private var monitorLink: some View {
        Button {
            router.showMonitor()
        } label: {
            PanelPillLabel("连接详情", systemImage: "waveform.path.ecg")
        }
        .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
        .accessibilityIdentifier("monitor")
    }

    /// 「滑动以启动」 above the tab bar: 16 pt margins, 12 pt above the bar, a 24 pt canvas fade
    /// above it and no material (figure 3 is a white control on grey).
    private var pinnedSlider: some View {
        VStack(spacing: 0) {
            LinearGradient(colors: [PageColor.canvas.opacity(0), PageColor.canvas], startPoint: .top, endPoint: .bottom)
                .frame(height: Space.xl)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            HomeSpeedSlider()
                .frame(maxWidth: Layout.readableWidth)
                .padding(.horizontal, Layout.screenMarginNarrow)
                .padding(.bottom, Space.s)
                .frame(maxWidth: .infinity)
                .background(PageColor.canvas)
        }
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

/// A user-started connect or disconnect, for haptics.
private struct HomePendingAction {
    let action: HeroConnectAction
    let since: Date

    /// Connecting can take a while; anything later than this is not the tap's outcome.
    var isRecent: Bool { Date().timeIntervalSince(since) < 30 }
}
