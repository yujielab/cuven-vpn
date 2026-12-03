import SwiftUI

/// 诊断与安全 › 诊断 › 扩展资源 (ROADMAP16 W1, §1.7 ledgers; device gates B0 and LEDGER): the packet
/// tunnel extension's memory, from one `cuven.stats.v1` request when the page opens and on
/// ↻ 重新读取. When iOS refuses the app's messages, the snapshot 监控 last read through the 统计中转
/// stands in, with its time.
///
/// Layout (VISUAL11 §3.2 诊断, SD8, SD9): a status card (glyph, headline, when it was read, then
/// ↻ 重新读取 and 拷贝), the figures one tap deeper than 诊断 as key/value rows with mono values, and
/// a footnote. The figures are numbers only; they stay in memory and are never stored or sent.
/// 拷贝 puts the same text on this device's pasteboard only, where it expires after 10 minutes.
struct ExtensionResourcesView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var resources: ExtensionResources?
    @State private var running = false
    @State private var copied = false

    var body: some View {
        PanelPage("扩展资源", description: "隧道扩展的内存用量") {
            VStack(alignment: .leading, spacing: PanelMetrics.labelToCard) {
                statusCard
                PanelFootnote("只在本机读取，不保存")
            }
            if let resources, !resources.rows.isEmpty {
                PanelSection("内存", footnote: "数值来自 iOS 和 Go 运行时，只在内存中；上限由 iOS 决定") {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(resources.rows.enumerated()), id: \.offset) { index, row in
                            if index > 0 { PanelDivider() }
                            // The ✓ and ⚠ marks are seen and copied; VoiceOver reads them as words.
                            PageValueRow(row.key, value: row.shownValue, footnote: row.footnote)
                                .accessibilityLabel(row.spokenText)
                        }
                    }
                    .padding(.horizontal, PanelMetrics.cardPadding)
                    .panelSurface(PanelRadius.cardShape)
                }
                .transition(.opacity)
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: resources)
        .task { await read() }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }

    private var connected: Bool { vpn.status == .connected || vpn.status == .reasserting }

    private func read() async {
        guard !running else { return }
        running = true
        defer { running = false }
        await SigningState.shared.load()
        var reply: StatsReadResult?
        if connected {
            let outcome = await vpn.providerRequest(TunnelStatsSnapshot.messageData,
                                                    timeout: TunnelStatsModel.requestTimeout)
            reply = StatsReply.classify(outcome)
        }
        resources = ExtensionResources.make(
            connected: connected, reply: reply, monitor: monitorSnapshot,
            refused: SigningState.shared.blocksMessages, now: Date()
        )
    }

    /// The snapshot 监控 accepted last, only when it belongs to the connection that is up now.
    private var monitorSnapshot: (snapshot: TunnelStatsSnapshot, at: Date)? {
        let stats = TunnelStatsModel.shared
        guard let snapshot = stats.snapshot, let at = stats.receivedAt else { return nil }
        if let since = vpn.connectedDate, at < since { return nil }
        return (snapshot, at)
    }

    // MARK: Status

    /// The 诊断 verdict card's shape (SD9): before the first result the same card holds a spinner
    /// and 「正在读取」, so nothing moves when the result arrives; the actions are disabled while a
    /// read runs (SD8).
    private var statusCard: some View {
        PanelCard(.content) {
            VStack(alignment: .leading, spacing: Space.m) {
                HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                    ZStack {
                        if running || resources == nil {
                            ProgressView()
                                .controlSize(.small)
                        } else if let resources {
                            Image(systemName: Self.symbol(resources))
                                .font(.title3)
                                .foregroundStyle(Self.tint(resources))
                        }
                    }
                    .frame(width: 24)
                    .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: Space.xxs) {
                        Text(resources?.headline ?? "正在读取")
                            .font(.headline)
                            .foregroundStyle(CuvenColor.panelText)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(resources?.detail ?? "向隧道扩展读取一次")
                            .font(.footnote)
                            .foregroundStyle(CuvenColor.panelTextTertiary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .accessibilityElement(children: .combine)
                HStack(spacing: Space.s) {
                    Button {
                        Task { await read() }
                    } label: {
                        PanelPillLabel("重新读取", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(PanelButtonStyle(kind: .grey))
                    .disabled(running)
                    if let resources, !resources.rows.isEmpty {
                        Button {
                            // Not handed to Universal Clipboard, and gone after 10 minutes (DESIGN13 H4).
                            LocalPasteboard.copy(resources.text(appVersion: DiagnosticsModel.appVersion))
                            copied = true
                        } label: {
                            PanelPillLabel(copied ? "已拷贝" : "拷贝", systemImage: copied ? "checkmark" : "doc.on.doc")
                        }
                        .buttonStyle(PanelButtonStyle(kind: .grey))
                        .disabled(running)
                        .accessibilityHint("拷贝这些数值和应用版本；只留在本机剪贴板，10 分钟后清除")
                    }
                }
            }
        }
    }

    private static func symbol(_ resources: ExtensionResources) -> String {
        switch resources.reading {
        case .figures(let memory):
            ExtensionResources.withinCeilings(memory) ? "checkmark.circle.fill" : "exclamationmark.circle.fill"
        case .notConnected, .noFigures, .unreadable:
            "info.circle.fill"
        }
    }

    /// Success within the budget, the warning tint above it; the accent for "nothing to read",
    /// never red (SD2).
    private static func tint(_ resources: ExtensionResources) -> Color {
        switch resources.reading {
        case .figures(let memory):
            ExtensionResources.withinCeilings(memory) ? CuvenColor.success : CuvenColor.panelWarningText
        case .notConnected, .noFigures, .unreadable:
            CuvenColor.panelAccent
        }
    }
}
