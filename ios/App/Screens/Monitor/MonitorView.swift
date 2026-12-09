import NetworkExtension
import SwiftUI

// 诊断与安全 › 监控, rebuilt for everyone (docs/branches/APP.md, 2026-12): a few stable numbers a
// customer cares about, in one column of panel cards.
//
// 1. 状态: connected or not, the server, the time connected.
// 2. 速度: down and up now, and the last 60 seconds as a chart.
// 3. 本次用量: data downloaded and uploaded in this connection.
// 4. 保护: the running mode and the trackers blocked (the report opens from there).
// 5. 详细信息: folded; line, latency, encryption, reconnects, each protection, in plain words,
//    only as the running session reports them (「—」 until it does).
//
// Battery: the tick and the polling run only while the page is on screen, the app is active and
// the tunnel is live; otherwise the page publishes one frame and does no further work.
//
// Stability rules: the page has the same cards and rows in every state, so connecting,
// reconnecting or losing the figures never moves anything; values that are not known read 「—」
// in fields whose width is reserved. One tick a second (`TunnelStatsModel.pollLive`) publishes
// a frame (`MonitorDisplay`); views read single fields of it, so only the numbers redraw, and
// nothing animates on the tick. The only motion is the 详细信息 disclosure, which respects
// Reduce Motion.

struct MonitorSection: View {
    /// The content width of the page (the cards keep to the readable width).
    let availableWidth: CGFloat
    /// 诊断与安全 is the selected page (the section itself is only built while it is selected).
    let visible: Bool

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.scenePhase) private var scenePhase

    private var display: MonitorDisplay { MonitorDisplay.shared }

    private var mode: MonitorMode { MonitorMode(vpn.status) }

    /// Polling runs only while all of these hold (DESIGN-UI §6.1, SPEC-UI §10.5).
    private var pollKey: MonitorPollKey {
        MonitorPollKey(live: mode == .live, active: scenePhase == .active, visible: visible)
    }

    var body: some View {
        let key = MonitorTaskKey(poll: pollKey, mode: mode)
        VStack(alignment: .leading, spacing: PanelMetrics.sectionGap) {
            MonitorStatusCard(display: display)
            MonitorSpeedSection(display: display)
            MonitorUsageSection(display: display)
            MonitorProtectionSection(display: display)
            MonitorDetailsSection(display: display)
        }
        .frame(maxWidth: Layout.readableWidth, alignment: .topLeading)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .task(id: key) {
            // Cancelled when the key changes or the view disappears (another section, page or
            // the background).
            await Self.run(polls: key.poll.polls)
        }
        .onChange(of: vpn.tunnelRunning) { _, running in
            // Counters belong to one tunnel session and are cleared on disconnect.
            if !running { TunnelStatsModel.shared.reset() }
        }
    }

    /// Publishes the current mode's frame at once, then, while polling, one frame a tick.
    @MainActor
    private static func run(polls: Bool) async {
        let vpn = VPNController.shared
        let stats = TunnelStatsModel.shared
        let display = MonitorDisplay.shared
        display.begin()
        display.tick(vpn: vpn, stats: stats)
        guard polls else { return }
        await stats.pollLive(vpn, every: MonitorTick.interval) {
            display.tick(vpn: vpn, stats: stats)
        }
    }
}

/// The page task restarts when polling starts or stops and when the mode changes (so a
/// disconnect publishes its frame at once, without polling).
struct MonitorTaskKey: Equatable {
    let poll: MonitorPollKey
    let mode: MonitorMode
}
