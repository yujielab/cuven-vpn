import NetworkExtension
import SwiftUI

// The speed test on 主屏幕 (SPEC10 §1–§3, SPEC11 §1, VISUAL11 §3.1): figure 1 (下载, 上传, then
// 延迟 / 抖动 / 丢包) and figure 2 (丢包测量) in one white card, and figure 3 (「滑动以启动」) on the
// canvas. All of it reads `SpeedTestModel.shared`, so results survive switching pages; they live in
// memory only.

/// Figures 1 and 2 in one card (in the owner's source they share one white page).
struct HomeSpeedTestCard: View {
    private var model: SpeedTestModel { SpeedTestModel.shared }

    var body: some View {
        let snapshot = model.snapshot
        VStack(alignment: .leading, spacing: 0) {
            SpeedDirectionPanel(.download, result: snapshot.download, isLive: snapshot.phase == .download,
                                formatMbps: { SpeedFormat.mbps($0) })
            SpeedDirectionPanel(.upload, result: snapshot.upload, isLive: snapshot.phase == .upload,
                                formatMbps: { SpeedFormat.mbps($0) })
                .padding(.top, 28)
            SpeedMetricsRow(snapshot: snapshot, formatMilliseconds: { SpeedFormat.milliseconds($0) })
                .padding(.top, Space.xxl)
            if let relay = snapshot.relay {
                RelaySegmentLine(relay: relay, snapshot: snapshot)
                    .padding(.top, Space.m)
                    .transition(.opacity)
            }
            PacketLossCard(snapshot: snapshot, formatMilliseconds: { SpeedFormat.milliseconds($0) })
                .padding(.top, 28)
        }
        .pageCard(padding: PageMetrics.speedCardPadding)
        .animation(PageMotion.quick, value: snapshot.relay == nil)
    }
}

/// The quiet lines under the metrics row (SPEC11 §5): 「到中继 ↓ 48.2 · ↑ 12.1 Mbps · 38 ms」 with
/// ⓘ, then 「瓶颈在中继到互联网」 or 「瓶颈在手机到中继」 when one part of the path is clearly the
/// slower one. An older relay reads 「更新服务器后可测到中继的速度」. Only the changed digits of the
/// three numbers cross-fade (`tick`); the words stay still. Where the line does not fit on one
/// row, it wraps as plain text.
struct RelaySegmentLine: View {
    let relay: RelaySegmentResult
    let snapshot: SpeedTestSnapshot

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let line = RelaySegmentText.line(relay)
        let detail = RelaySegmentText.detail(relay, snapshot)
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            VStack(alignment: .leading, spacing: 2) {
                if RelaySegmentText.showsValues(relay) {
                    let numbers = RelaySegmentText.numbers(relay)
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 0) {
                            Text("到中继 ↓ ")
                            TickText(numbers.down)
                            Text(" · ↑ ")
                            TickText(numbers.up)
                            Text(" Mbps · ")
                            TickText(numbers.latency)
                            Text(" ms")
                        }
                        .fixedSize()
                        Text(line)
                            .monospacedDigit()
                    }
                } else {
                    Text(line)
                        .transition(.opacity)
                }
                if let detail {
                    Text(detail)
                        .transition(.opacity)
                }
            }
            .font(.footnote)
            .foregroundStyle(PageColor.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text(RelaySegmentText.spoken(relay) + (detail.map { "，\($0)" } ?? "")))
            SpeedInfoButton(.relay)
        }
        .animation(PageMotion.adaptive(PageMotion.quick, reduceMotion), value: RelaySegmentText.showsValues(relay))
        .animation(PageMotion.adaptive(PageMotion.quick, reduceMotion), value: detail)
    }
}

/// Figure 3 with the SPEC10 decisions: the subtitle names the server (or says the test goes
/// direct), and the control is disabled while the tunnel connects or reconnects, with the reason
/// as its subtitle. A running test can always be stopped.
struct HomeSpeedSlider: View {
    @EnvironmentObject private var vpn: VPNController

    private var model: SpeedTestModel { SpeedTestModel.shared }

    var body: some View {
        let snapshot = model.snapshot
        let availability = SpeedTestAvailability.make(
            status: vpn.status, applying: vpn.applyingSettings, serverName: vpn.displayedServer?.displayName
        )
        VStack(alignment: .leading, spacing: Space.xs) {
            SlideToStartControl(
                phase: snapshot.phase, progress: snapshot.progress, subtitle: availability.subtitle,
                isEnabled: availability.canStart,
                onStart: start, onStop: { model.stop() }
            )
            if snapshot.limitedByDataMode {
                PanelFootnote("低数据模式下已降低用量上限")
            }
        }
        // 对比测试 records the relay segment's download once it is measured.
        .onChange(of: snapshot.phase) { previous, _ in
            if previous == .relay, let mbps = model.snapshot.relay?.downloadMbps {
                ComparisonRecorder.shared.observe(relayMbps: mbps)
            }
        }
    }

    private func start() {
        let throughTunnel = vpn.status == .connected
        // 智能模式 and 高安全模式 drop plain DNS in the core, so packet loss is skipped with a reason.
        let strict = vpn.configuredProfile.map { $0.smartMode || $0.highSecurity } ?? false
        // Through a Cuven Solomon HTTPS relay, the phone → relay segment runs first (SPEC11 §5).
        model.start(throughTunnel: throughTunnel, blocksPlainDNS: strict,
                    relay: throughTunnel ? vpn.relaySpeedRequest() : nil)
    }
}

/// Whether a speed test may start, and the slider's subtitle (SPEC10 §1 "Subtitle"). Pure.
struct SpeedTestAvailability: Equatable {
    let canStart: Bool
    let subtitle: String

    static func make(status: NEVPNStatus, applying: Bool, serverName: String?) -> SpeedTestAvailability {
        if applying {
            return SpeedTestAvailability(canStart: false, subtitle: "正在应用设置，稍后再测")
        }
        switch status {
        case .connected:
            return SpeedTestAvailability(canStart: true, subtitle: serverName ?? "经隧道测速")
        case .connecting:
            return SpeedTestAvailability(canStart: false, subtitle: "正在连接，稍后再测")
        case .reasserting:
            // Fail-closed: traffic is blocked while the tunnel reconnects.
            return SpeedTestAvailability(canStart: false, subtitle: "正在重连，暂不能测速")
        case .disconnecting:
            return SpeedTestAvailability(canStart: false, subtitle: "正在断开，稍后再测")
        default:
            return SpeedTestAvailability(canStart: true, subtitle: "未连接 · 直连测速")
        }
    }
}
