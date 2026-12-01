import NetworkExtension
import SwiftUI

// 连接 (DESIGN-UI §2.1, amended by SPEC-UI §8.6; layout per GUIDELINES-UI §1.5 and §2.3).
//
// Column 1 (primary): the hero, the connect control and the callouts. Column 2 (secondary): the
// current server, the protection summary and, in the two-column layout, three facts tiles.
// Two equal columns appear only when the measured content width holds two Dynamic-Type-scaled
// columns (never at accessibility sizes); the switch is an AnyLayout, so the hero glyph keeps its
// state and the scroll position survives folding and unfolding.
//
// The facts shown here come from the controller and the saved profiles: in phase 1 the carrier
// is fixed per profile, so Home needs no polling (the 监控 tab owns the live statistics).

struct HomeView: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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
                .padding(.top, Layout.heroTop(horizontalSizeClass))
                .padding(.bottom, Layout.pageBottom)
                .frame(maxWidth: Layout.dashboardWidth)
                .cuvenReadWidth($contentWidth)
                .frame(maxWidth: .infinity)
        }
        .cuvenScreenMargins()
        .background(CuvenColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        .navigationTitle("连接")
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
            : AnyLayout(VStackLayout(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)))
        return layout {
            HomeClock { now in
                heroColumn(now: now)
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
            detailColumn
                .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

    // MARK: Column 1: hero, connect control, callouts

    private func heroColumn(now: Date) -> some View {
        let hero = vpn.heroState(reassertingSince: nil, now: now)
        return VStack(alignment: .leading, spacing: 0) {
            HeroStatus(hero: hero, now: now, showsUptime: !twoColumns)
            HeroConnectControl(hero: hero) { action in
                perform(action)
            }
            .padding(.top, Layout.heroToControl)
            callouts(hero: hero)
        }
    }

    private func callouts(hero: HeroState) -> some View {
        let showsError = vpn.loaded && !hero.showsError
        let key = HomeCalloutKey(paused: vpn.alwaysOnPaused, error: showsError ? vpn.error : nil, notice: vpn.notice)
        return VStack(alignment: .leading, spacing: Space.s) {
            if key.paused {
                // The button shows only while resuming is possible (Callout draws it only with a
                // title).
                Callout(
                    "始终开启已暂停：iOS 关闭了按需连接，例如在“设置”中断开了 VPN。恢复前 Cuven Solomon 不会自动连接，断开时流量不经 VPN 直接发出。",
                    tone: .warning,
                    actionTitle: vpn.canResume ? "恢复" : nil,
                    action: { resumeOnDemand() }
                )
                .transition(Motion.insert(reduceMotion))
            }
            if let error = key.error {
                Callout(error, tone: .critical)
                    .accessibilityAddTraits(.updatesFrequently)
                    .transition(Motion.insert(reduceMotion))
            }
            if let notice = key.notice {
                Callout(notice, tone: .accent, actionTitle: "知道了") {
                    vpn.dismissNotice()
                }
                .transition(Motion.insert(reduceMotion))
            }
        }
        .padding(.top, key.isEmpty ? 0 : Space.xl)
        .frame(maxWidth: .infinity, alignment: .leading)
        .animation(reduceMotion ? Motion.reduced : Motion.reveal, value: key)
    }

    // MARK: Column 2: server, protection, facts

    @ViewBuilder
    private var detailColumn: some View {
        VStack(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)) {
            if let server = vpn.displayedServer {
                CardSection("当前服务器") {
                    currentServerCard(server)
                }
                if let profile = vpn.configuredProfile {
                    CardSection("保护") {
                        protectionCard(profile)
                    }
                }
                if twoColumns {
                    CardSection("本次连接") {
                        HomeClock { now in
                            factTiles(server: server, now: now)
                        }
                    }
                }
            } else if vpn.loaded {
                CardSection("当前服务器") {
                    ScanEmptyCard()
                }
            }
        }
    }

    /// An icon row: the transport symbol in the icon column on K2, baseline-aligned with the
    /// title's first line; name, endpoint and chips on K3; the chevron on K4, centered on the
    /// text block.
    private func currentServerCard(_ server: ServerDetails) -> some View {
        Button {
            router.select(.servers)
        } label: {
            CuvenCard {
                HStack(alignment: .center, spacing: Layout.controlGap) {
                    HStack(alignment: .firstTextBaseline, spacing: Keyline.iconGap) {
                        Image(systemName: server.iconName)
                            .font(.body)
                            .foregroundStyle(CuvenColor.textSecondary)
                            .cuvenIconColumn()
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                            Text(server.displayName)
                                .cuvenFont(.rowTitle)
                                .foregroundStyle(CuvenColor.textPrimary)
                                .fixedSize(horizontal: false, vertical: true)
                            Text(server.endpoint)
                                .cuvenFont(.mono, color: CuvenColor.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)
                            ServerChipFlow(spacing: Space.xs) {
                                ValueChip(server.protocolTitle)
                                ValueChip(server.certificateTitle)
                                if let state = serverStateChip(server) {
                                    state
                                }
                            }
                            .padding(.top, Layout.chipTopGap - Layout.rowTextSpacing)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    CuvenChevron()
                }
            }
        }
        .buttonStyle(HomeCardButtonStyle())
        .accessibilityHint("打开“服务器”")
    }

    /// 待保存 for a scanned server not saved yet; 未确认在用 while connected with fallback saved and
    /// no answer from the extension; 备用服务器 while the tunnel runs on the alternate after an
    /// automatic switch.
    private func serverStateChip(_ server: ServerDetails) -> ValueChip? {
        if vpn.hasNewCredential && server == vpn.server {
            return ValueChip("待保存", tone: .warning)
        }
        // The extension did not say which saved server it uses (诊断 shows why): this card shows the
        // primary, which may not be the one in use. The protocol chip beside it is the primary's.
        if vpn.activeTransportUnknown {
            return ValueChip("未确认在用", tone: .warning)
        }
        if let active = vpn.activeTransport, active == server.transport,
           let saved = vpn.configuredProfile, active != saved.transport {
            return ValueChip("备用服务器", tone: .accent)
        }
        return nil
    }

    private func protectionCard(_ profile: VPNProfile) -> some View {
        Button {
            router.select(.monitor)
        } label: {
            CuvenCard {
                HStack(alignment: .center, spacing: Layout.controlGap) {
                    VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                        Text("保护状态")
                            .cuvenFont(.rowTitle)
                            .foregroundStyle(CuvenColor.textPrimary)
                        Text(protectionSummary(profile))
                            .cuvenFont(.rowDetail)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    CuvenChevron()
                }
            }
        }
        .buttonStyle(HomeCardButtonStyle())
        .accessibilityHint("打开“监控”")
    }

    /// The protections the saved configuration turns on, from the same profile fields the
    /// monitor's configured mode reads (SPEC-UI §7.8). Live values are on 监控.
    private func protectionSummary(_ profile: VPNProfile) -> String {
        var enabled: [String] = []
        if profile.alwaysOn { enabled.append("断网保护") }
        if profile.preventsBypass { enabled.append("防绕过") }
        if profile.strict { enabled.append("加密 DNS") }
        if profile.blocksLAN { enabled.append("阻止局域网") }
        if profile.transport == .hy2 && profile.requirePostQuantum { enabled.append("后量子") }
        guard !enabled.isEmpty else { return "未开启额外保护。在“监控”中查看详情。" }
        return enabled.joined(separator: "、") + " 已开启"
    }

    /// 运行时间 over a pair of 协议 and 通道 tiles. Tiles come in even counts (GUIDELINES-UI
    /// §1.5), and the pair stacks when its values do not fit side by side.
    private func factTiles(server: ServerDetails, now: Date) -> some View {
        let uptime = HeroUptime.seconds(vpn: vpn, now: now)
        return VStack(alignment: .leading, spacing: Layout.cardGap) {
            StatTile("运行时间", value: uptime.map { HeroUptime.text(seconds: $0) } ?? "—", unit: nil,
                     footnote: uptime == nil ? "连接后开始计时" : nil,
                     systemImage: "clock", numericValue: uptime.map { Double($0) })
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: Layout.cardGap) {
                    protocolTile(server)
                    channelTile(server)
                }
                VStack(alignment: .leading, spacing: Layout.cardGap) {
                    protocolTile(server)
                    channelTile(server)
                }
            }
        }
    }

    private func protocolTile(_ server: ServerDetails) -> some View {
        StatTile("协议", value: server.transport.title, unit: nil, systemImage: server.iconName)
    }

    private func channelTile(_ server: ServerDetails) -> some View {
        StatTile("通道", value: Self.channelTitle(server), unit: nil,
                 systemImage: "antenna.radiowaves.left.and.right")
    }

    /// The carrier a profile uses (SPEC-UI §7.6 `CarrierLabel.chip`): HTTP/3 over QUIC for Cuven
    /// Solomon, the legacy raw UDP for early profiles, QUIC for Hysteria 2.
    static func channelTitle(_ server: ServerDetails) -> String {
        switch server.transport {
        case .cuvenWG: server.https3 ? "HTTP/3 · QUIC" : "UDP（旧版）"
        case .hy2: "QUIC"
        }
    }

    // MARK: Actions and haptics

    private func resumeOnDemand() {
        Task { await vpn.resumeOnDemand() }
    }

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
private struct HomeClock<Content: View>: View {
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

/// What the callout stack shows, so insertions and removals animate together.
private struct HomeCalloutKey: Equatable {
    let paused: Bool
    let error: String?
    let notice: String?

    var isEmpty: Bool { !paused && error == nil && notice == nil }
}

/// A whole card as a button: an immediate, subtle press tint clipped to the card (color never
/// animates on press, GUIDELINES-UI §5.1); the card keeps its own colors.
private struct HomeCardButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .overlay {
                Radius.cardShape
                    .fill(CuvenColor.textPrimary.opacity(configuration.isPressed ? 0.05 : 0))
                    .allowsHitTesting(false)
                    .transaction { $0.animation = nil }
            }
            .contentShape(Radius.cardShape)
    }
}

/// The empty state when no server is configured (DESIGN-UI §2.1, SPEC-UI §8.6): icon 36, 12,
/// title, 4, explanation, 16, at most one action, and the key-handling footnote
/// (GUIDELINES-UI §2.3 "Dashed / empty card"). On 连接 it holds only text (the connect control
/// already offers 扫描二维码); 服务器 passes an action, which adds one outline button.
struct ScanEmptyCard: View {
    private let action: (() -> Void)?

    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 36

    init(action: (() -> Void)? = nil) {
        self.action = action
    }

    var body: some View {
        DashedCard {
            Image(systemName: "qrcode.viewfinder")
                .font(.system(size: iconSize, weight: .regular))
                .foregroundStyle(CuvenColor.textSecondary)
                .accessibilityHidden(true)
            VStack(spacing: Layout.rowTextSpacing) {
                Text(action == nil ? "扫描二维码" : "添加服务器")
                    .cuvenFont(.cardTitle)
                    .foregroundStyle(CuvenColor.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                Text("支持 CUVEN1 二维码和 hysteria2:// 链接，也可以从照片或截图识别。在服务器上运行一键部署脚本后，终端会显示二维码。")
                    .cuvenFont(.rowDetail)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let action {
                Button(action: action) {
                    Label("扫描二维码", systemImage: "qrcode.viewfinder")
                }
                .buttonStyle(CuvenOutlineButtonStyle(iconLeading: true))
                .padding(.top, Space.xxs)
            }
            Text("Cuven Solomon 没有账号和文本输入。二维码含连接密钥，请像密码一样保管。")
                .cuvenFont(.reason)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, Space.xxs)
        }
    }
}
