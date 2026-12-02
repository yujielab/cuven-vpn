import NetworkExtension
import SwiftUI

// 诊断与安全 › 监控 (SPEC11 §1; formerly the 监控 tab, DESIGN-UI §2.2, SPEC-UI §8.8).
//
// First this connection's card (the protection summary and the facts the former 连接 page showed
// in its own cards and tiles), then the live sections. Three modes: live (connected or
// reconnecting), connecting, and not connected. In live mode the section polls the tunnel
// extension once a second, and only while it is the visible section of 诊断与安全, the scene is
// active and the tunnel is up; switching sections or pages, backgrounding the app or disconnecting
// cancels the task. The numbers live in child views that read `TunnelStatsModel`, so the 1 s tick
// never re-renders this view.
//
// Live sections sit in two equal columns when the measured width holds two Dynamic-Type-scaled
// `twoColumnMin` columns plus the gutter (GUIDELINES-UI §1.5; left: 实时, 连接, 加密路径; right:
// 流量构成, 保护); the switch is an AnyLayout, so glyph drawing state survives folding and rotation.

struct MonitorSection: View {
    /// The content width of the page, for the columns.
    let availableWidth: CGFloat
    /// 诊断与安全 is the selected page (the section itself is only built while it is selected).
    let visible: Bool

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// Minimum width of one column, scaled with the text size (GUIDELINES-UI §1.2 twoColumnMin).
    @ScaledMetric(relativeTo: .body) private var columnMin: CGFloat = Layout.columnMinWidth

    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    private var mode: MonitorMode { MonitorMode(vpn.status) }

    private var twoColumns: Bool {
        CuvenColumns.isTwoColumn(width: availableWidth, columnMin: columnMin, dynamicTypeSize: dynamicTypeSize)
    }

    /// Polling runs only while all of these hold (DESIGN-UI §6.1, SPEC-UI §10.5).
    private var pollKey: MonitorPollKey {
        MonitorPollKey(live: mode == .live, active: scenePhase == .active, visible: visible)
    }

    var body: some View {
        let polls = pollKey.polls
        VStack(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)) {
            MonitorStatusPill(mode: mode, reasserting: vpn.status == .reasserting)
            if vpn.displayedServer != nil {
                MonitorSessionCard()
                    .frame(maxWidth: twoColumns ? Layout.readableWidth : .infinity, alignment: .leading)
            }
            content
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .task(id: pollKey) { [polls] in
            // Cancelled when the key changes or the view disappears (another section, page or
            // the background).
            guard polls else { return }
            await TunnelStatsModel.shared.pollLive(VPNController.shared, every: .seconds(1))
        }
        .onChange(of: vpn.tunnelRunning) { _, running in
            // Counters belong to one tunnel session and are cleared on disconnect.
            if !running { stats.reset() }
        }
    }

    // MARK: Modes

    @ViewBuilder
    private var content: some View {
        ZStack(alignment: .topLeading) {
            switch mode {
            case .live:
                liveSections
                    .transition(.opacity)
            case .connecting:
                MonitorConnectingCard()
                    .transition(.opacity)
            case .notConnected:
                notConnectedSections
                    .transition(.opacity)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: mode)
    }

    private var liveSections: some View {
        let layout = twoColumns
            ? AnyLayout(HStackLayout(alignment: .top, spacing: Layout.columnGap))
            : AnyLayout(VStackLayout(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)))
        let tileWidth = CuvenColumns.columnWidth(width: availableWidth, twoColumns: twoColumns)
        return layout {
            VStack(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)) {
                MonitorRealtimeSection(availableWidth: tileWidth)
                MonitorConnectionSection()
                MonitorPathSection()
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
            VStack(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)) {
                MonitorCompositionSection()
                MonitorLiveProtectionSection(fallback: configuredProtection)
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

    private var notConnectedSections: some View {
        VStack(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)) {
            MonitorNotConnectedCard()
            if let summary = configuredProtection {
                MonitorProtectionCard(summary: summary)
            }
        }
        .frame(maxWidth: twoColumns ? Layout.readableWidth : .infinity, alignment: .leading)
    }

    // MARK: Configured protection

    /// The saved configuration's protections, or the unsaved draft's when nothing is saved yet;
    /// nil without any server (DESIGN-UI §2.2.6).
    private var configuredProtection: ProtectionSummary? {
        if let profile = vpn.configuredProfile {
            return ProtectionStatus.configured(profile, obfuscationTitle: profile.obfuscationLevel.title)
        }
        guard vpn.server != nil else { return nil }
        // The same derivation as VPNProfile's init and computed switches.
        let alwaysOn = vpn.alwaysOn
        let draft = ConfiguredProtection(
            alwaysOn: alwaysOn,
            preventsBypass: vpn.preventBypass || vpn.strict || alwaysOn,
            strict: vpn.strict,
            postQuantumRequired: vpn.transport == .hy2 && (vpn.requirePostQuantum || vpn.smartMode)
        )
        return ProtectionStatus.configured(draft, obfuscationTitle: vpn.obfuscationLevel.title)
    }
}

// MARK: - Mode and polling key

enum MonitorMode: Equatable {
    /// Connected or reconnecting: statistics are polled.
    case live
    case connecting
    case notConnected

    init(_ status: NEVPNStatus) {
        switch status {
        case .connected, .reasserting: self = .live
        case .connecting: self = .connecting
        default: self = .notConnected
        }
    }
}

private struct MonitorPollKey: Equatable {
    let live: Bool
    let active: Bool
    let visible: Bool

    var polls: Bool { live && active && visible }
}

/// The design-system metrics 监控 uses, under the names its views read.
enum MonitorLayout {
    /// The gutter between the two card columns.
    static let columnGap: CGFloat = Layout.columnGap
    /// The stat tile grid gap (GUIDELINES-UI §1.1 `s`).
    static let tileGap: CGFloat = Layout.cardGap
    /// KeyValueRow's vertical padding, for rows laid out like it.
    static let keyValueRowPadding: CGFloat = Layout.compactRowPaddingV
    /// A primary button inside a card (GUIDELINES-UI §2.3: min 50).
    static let inCardButtonHeight: CGFloat = Layout.inCardButtonHeight
    /// Glyphs in card titles and in-card buttons never grow past this at accessibility sizes.
    static let cardGlyphCap: CGFloat = Layout.cardGlyphCap

    /// The largest allowed tile count per row that fits `width` (never 3: even counts divide
    /// cleanly on the fold, GUIDELINES-UI §1.5).
    static func tileColumns(for width: CGFloat, minimum: CGFloat, spacing: CGFloat,
                            allowed: [Int] = [4, 2, 1]) -> Int {
        CuvenColumns.tilesPerRow(width: width, minimum: minimum, spacing: spacing, allowed: allowed)
    }
}

// MARK: - Header pill

/// The first row: 「实时 · 每秒更新」 while snapshots arrive, 「正在读取统计」 before the first one,
/// 「读不到统计」 once reads keep failing, 「重连中」 while reconnecting, else the mode. It reads
/// only the model's phase and stale flag, which change rarely, so the tick does not redraw it.
private struct MonitorStatusPill: View {
    let mode: MonitorMode
    let reasserting: Bool

    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        let pill = content
        MonitorStatePill(text: pill.text, tone: pill.tone, glyph: pill.glyph, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var content: (text: String, tone: StatusTone, glyph: GlyphState) {
        switch mode {
        case .live:
            switch MonitorLiveHeader.make(reasserting: reasserting, phase: stats.phase, stale: stats.stale) {
            case .reconnecting: return ("重连中", .warning, .progress(nil))
            case .unreadable: return ("读不到统计", .warning, StatusTone.warning.shapeGlyph)
            case .reading: return ("正在读取统计", .neutral, .progress(nil))
            case .live: return ("实时 · 每秒更新", .success, .done)
            }
        case .connecting:
            return ("正在连接", .neutral, .connecting)
        case .notConnected:
            return ("未连接", .neutral, .idle)
        }
    }
}

// MARK: - This connection

/// This connection's facts as one card of key/value rows (VISUAL11 §3.2): the protections the
/// saved configuration turns on, the uptime, the protocol and the carrier. They come from the
/// controller and the saved profile; the live values are in the sections below.
private struct MonitorSessionCard: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        VStack(alignment: .leading, spacing: PageMetrics.labelToCard) {
            PageSectionLabel("本次连接")
            VStack(alignment: .leading, spacing: 0) {
                if let profile = vpn.configuredProfile {
                    PageValueRow("保护", value: Self.protectionSummary(profile))
                    PageDivider()
                }
                HomeClock { now in
                    PageValueRow("运行时间", value: HeroUptime.seconds(vpn: vpn, now: now).map { HeroUptime.text(seconds: $0) } ?? "–",
                                 footnote: HeroUptime.seconds(vpn: vpn, now: now) == nil ? "连接后开始计时" : nil)
                }
                if let server = vpn.displayedServer {
                    PageDivider()
                    PageValueRow("协议", value: server.transport.title)
                    PageDivider()
                    PageValueRow("通道", value: Self.channelTitle(server))
                }
            }
            .padding(.horizontal, PageMetrics.cardPadding)
            .pageCard(padding: nil)
        }
    }

    /// The protections the saved configuration turns on, from the same profile fields the
    /// configured mode below reads (SPEC-UI §7.8).
    static func protectionSummary(_ profile: VPNProfile) -> String {
        var enabled: [String] = []
        if profile.alwaysOn { enabled.append("断网保护") }
        if profile.preventsBypass { enabled.append("防绕过") }
        if profile.strict { enabled.append("加密 DNS") }
        if profile.blocksLAN { enabled.append("阻止局域网") }
        if profile.transport == .hy2 && profile.requirePostQuantum { enabled.append("后量子") }
        guard !enabled.isEmpty else { return "未开启额外保护" }
        return enabled.joined(separator: "、") + " 已开启"
    }

    /// The carrier a profile uses (SPEC-UI §7.6 `CarrierLabel.chip`): HTTP/3 over QUIC for Cuven
    /// Solomon, the legacy raw UDP for early profiles, QUIC for Hysteria 2.
    static func channelTitle(_ server: ServerDetails) -> String {
        switch server.transport {
        case .cuvenWG: server.https3 ? "HTTP/3 · QUIC" : "UDP（旧版）"
        case .hy2: "QUIC"
        }
    }
}
