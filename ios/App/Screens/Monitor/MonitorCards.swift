import NetworkExtension
import SwiftUI

// The sections of 监控 (DESIGN-UI §2.2 a–e, SPEC-UI §8.8). Each live section reads only the
// `TunnelStatsModel` properties it shows, so the 1 s tick redraws the numbers and nothing else:
// the path diagram and the header pills follow properties that change only with the connection.
// Cards stay solid (no glass on content); live numbers use tabular digits and roll on change.

// MARK: - a. 实时

/// Four stat tiles (rates and totals), the stale-data callout with its reason line (or, while the
/// statistics come through the keychain mailbox, the mailbox's line) and the 60-second throughput
/// chart.
struct MonitorRealtimeSection: View {
    /// The width of the column the tiles sit in, for the tile count per row.
    let availableWidth: CGFloat

    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .title) private var tileMin: CGFloat = Layout.tileMinWidth

    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        let count = MonitorLayout.tileColumns(for: availableWidth, minimum: tileMin, spacing: MonitorLayout.tileGap)
        let columns = Array(repeating: GridItem(.flexible(), spacing: MonitorLayout.tileGap, alignment: .top),
                            count: count)
        let stale = stats.isStale
        let mailboxLine = stats.mailboxLine
        CardSection("实时", trailing: AnyView(Text("本次连接").cuvenFont(.caption))) {
            VStack(alignment: .leading, spacing: Layout.cardGap) {
                LazyVGrid(columns: columns, alignment: .leading, spacing: MonitorLayout.tileGap) {
                    ForEach(tiles) { tile in
                        StatTile(tile.label, value: tile.value, unit: tile.unit, footnote: tile.footnote,
                                 systemImage: tile.systemImage, numericValue: tile.numericValue)
                    }
                }
                if let mailboxLine {
                    // SPEC8-mailbox: the mailbox's state replaces the stale callout; the header pill
                    // still says when reads keep failing.
                    MonitorMailboxLine(line: mailboxLine) { router.showSecurity(.diagnostics) }
                        .transition(Motion.insert(reduceMotion))
                } else if stale {
                    // The reason names only the failure kind (and a system error's domain and code).
                    // When 诊断's verdict is that the signature refuses messages, it says so and links there.
                    let signature = SigningState.shared.blocksMessages
                    Callout("暂时读不到隧道统计数据", tone: .neutral,
                            detail: signature ? "签名不允许读取统计" : stats.lastFailure?.reason,
                            actionTitle: signature ? "查看诊断" : nil) {
                        router.showSecurity(.diagnostics)
                    }
                    .transition(Motion.insert(reduceMotion))
                }
                // The tiles carry the numbers; at accessibility sizes the chart is left out.
                if !dynamicTypeSize.isAccessibilitySize {
                    MonitorThroughputCard()
                }
            }
            .animation(reduceMotion ? Motion.reduced : Motion.reveal, value: stale)
            .animation(reduceMotion ? Motion.reduced : Motion.reveal, value: mailboxLine)
        }
        .task(id: stale) {
            // The signature is read once per process, and only once reads keep failing.
            if stale { await SigningState.shared.load() }
        }
    }

    /// Rates (「—」 until two samples), totals of this tunnel session, and a footnote on every tile
    /// so the tiles in a row keep one height: the recent peak under a rate, the packet count
    /// under a total.
    private var tiles: [MonitorTileContent] {
        guard let snapshot = stats.snapshot else {
            return MonitorTileContent.Kind.allCases.map { MonitorTileContent.loading($0) }
        }
        // While reconnecting nothing moves: the rates read 0 and the totals keep their values.
        let reconnecting = snapshot.phase == "reconnecting" || vpn.status == .reasserting
        let rates = reconnecting ? TrafficRates(up: 0, down: 0) : stats.rates
        let history = stats.history
        let peakUp = history.map(\.up).max()
        let peakDown = history.map(\.down).max()
        return [
            .rate(.uploadRate, rates?.up, peak: peakUp),
            .rate(.downloadRate, rates?.down, peak: peakDown),
            .total(.uploaded, bytes: snapshot.up.payload, packets: snapshot.up.packets),
            .total(.downloaded, bytes: snapshot.down.payload, packets: snapshot.down.packets),
        ]
    }
}

/// The small secondary line while 监控 reads the keychain mailbox (SPEC8-mailbox), with a link to
/// 诊断 when the line is about the signature or the mailbox stays silent.
private struct MonitorMailboxLine: View {
    let line: MailboxLine
    let showDiagnostics: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Text(line.text)
                .cuvenFont(.reason)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            if line.linksDiagnostics {
                Button("诊断", action: showDiagnostics)
                    .font(.footnote.weight(.semibold))
                    .buttonStyle(.borderless)
                    .frame(minHeight: Layout.minTapTarget)
                    .accessibilityHint("打开诊断页")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
    }
}

/// One stat tile's content.
struct MonitorTileContent: Identifiable, Equatable {
    enum Kind: String, CaseIterable {
        case uploadRate, downloadRate, uploaded, downloaded

        var label: String {
            switch self {
            case .uploadRate: "上传速率"
            case .downloadRate: "下载速率"
            case .uploaded: "已上传"
            case .downloaded: "已下载"
            }
        }

        var systemImage: String {
            switch self {
            case .uploadRate: "arrow.up"
            case .downloadRate: "arrow.down"
            case .uploaded: "arrow.up.to.line"
            case .downloaded: "arrow.down.to.line"
            }
        }
    }

    static let readingFootnote = "正在读取统计…"

    let kind: Kind
    let value: String
    let unit: String?
    let footnote: String?
    let numericValue: Double?

    var id: Kind { kind }
    var label: String { kind.label }
    var systemImage: String { kind.systemImage }

    static func loading(_ kind: Kind) -> MonitorTileContent {
        MonitorTileContent(kind: kind, value: "—", unit: nil, footnote: readingFootnote, numericValue: nil)
    }

    static func rate(_ kind: Kind, _ bytesPerSecond: Double?, peak: Double?) -> MonitorTileContent {
        guard let bytesPerSecond else { return loading(kind) }
        let formatted = TrafficFormat.rate(bytesPerSecond)
        let footnote = peak.map { "峰值 \(TrafficFormat.rateText($0))" } ?? readingFootnote
        return MonitorTileContent(kind: kind, value: formatted.value, unit: formatted.unit, footnote: footnote,
                                  numericValue: bytesPerSecond)
    }

    static func total(_ kind: Kind, bytes: Int64, packets: Int64) -> MonitorTileContent {
        let formatted = TrafficFormat.bytes(bytes)
        return MonitorTileContent(kind: kind, value: formatted.value, unit: formatted.unit,
                                  footnote: "\(max(0, packets).formatted(.number)) 个数据包",
                                  numericValue: Double(max(0, bytes)))
    }
}

/// 吞吐量 · 最近 60 秒: redrawn once a second, never animated, hidden from VoiceOver (the tiles
/// carry the numbers).
private struct MonitorThroughputCard: View {
    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        CuvenCard("吞吐量 · 最近 60 秒") {
            ThroughputChart(
                samples: stats.history.map {
                    ThroughputChart.Sample(id: Int(truncatingIfNeeded: $0.t), up: $0.up, down: $0.down)
                },
                format: { TrafficFormat.rateText($0) }
            )
        }
    }
}

// MARK: - b. 连接

/// Facts about the running connection, as key-value rows. Phase-2 counters appear only once the
/// extension reports them.
struct MonitorConnectionSection: View {
    @EnvironmentObject private var vpn: VPNController

    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        let snapshot = stats.snapshot
        let reconnecting = snapshot?.phase == "reconnecting" || vpn.status == .reasserting
        CuvenCard("连接", accessory: {
            MonitorStatePill(text: reconnecting ? "重连中" : "已连接",
                             tone: reconnecting ? .warning : .success,
                             glyph: reconnecting ? .progress(nil) : .done)
        }) {
            MonitorUptimeRow(connectedDate: vpn.connectedDate)
            KeyValueRow("协议", value: transportTitle(snapshot))
            MonitorChannelRow(chip: CarrierLabel.chip(snapshot?.carrier) ?? "—", session: snapshot?.session ?? "")
            KeyValueRow("延迟", value: TrafficFormat.milliseconds(snapshot?.rttMs),
                        footnote: minimumRTT(snapshot), numericValue: rtt(snapshot))
            KeyValueRow("密钥交换", value: snapshot?.keyExchange ?? "—")
            KeyValueRow("重连", value: snapshot.map { "\($0.reconnects)" } ?? "—",
                        footnote: snapshot?.connectedFor.map { "本次连接 \(TrafficFormat.duration($0))" },
                        numericValue: snapshot.map { Double($0.reconnects) })
            if let snapshot {
                counterRow("协议切换", snapshot.transportSwitches)
                counterRow("通道内重连", snapshot.carrierReconnects)
                counterRow("网络切换", snapshot.migrations)
                counterRow("通道切换", snapshot.carrierFallbacks)
            }
        }
    }

    private func transportTitle(_ snapshot: TunnelStatsSnapshot?) -> String {
        if let snapshot {
            return VPNTransport(rawValue: snapshot.transport)?.title ?? "—"
        }
        // With fallback saved and no answer from the extension, the primary is not assumed.
        if vpn.activeTransportUnknown { return "未知" }
        return (vpn.activeTransport ?? vpn.displayedServer?.transport)?.title ?? "—"
    }

    private func rtt(_ snapshot: TunnelStatsSnapshot?) -> Double? {
        guard let value = snapshot?.rttMs, value >= 0 else { return nil }
        return Double(value)
    }

    private func minimumRTT(_ snapshot: TunnelStatsSnapshot?) -> String? {
        guard let value = snapshot?.minRttMs, value >= 0 else { return nil }
        return "最低 \(value) ms"
    }

    /// A counter row shown only while the counter is reported and above zero.
    @ViewBuilder
    private func counterRow(_ title: String, _ value: Int64?) -> some View {
        if let value, value > 0 {
            KeyValueRow(title, value: "\(value)", numericValue: Double(value))
        }
    }
}

/// 运行时间 since iOS reported the session connected, ticking once a second while shown.
private struct MonitorUptimeRow: View {
    let connectedDate: Date?

    var body: some View {
        if let connectedDate {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let seconds = Int64(max(0, context.date.timeIntervalSince(connectedDate)))
                KeyValueRow("运行时间", value: TrafficFormat.duration(seconds), numericValue: Double(seconds))
                    .accessibilityAddTraits(.updatesFrequently)
            }
        } else {
            KeyValueRow("运行时间", value: "—")
        }
    }
}

/// The 通道 row: a neutral chip with the carrier and an antenna symbol that bounces once when a
/// new tunnel session starts (not under Reduce Motion). Laid out like KeyValueRow.
private struct MonitorChannelRow: View {
    let chip: String
    let session: String

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: Space.m) {
                key
                Spacer(minLength: Space.s)
                chipView
            }
            VStack(alignment: .leading, spacing: Space.xxs) {
                key
                chipView
            }
        }
        .padding(.vertical, MonitorLayout.keyValueRowPadding)
        .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("通道"))
        .accessibilityValue(Text(chip))
        .cuvenCardRow()
    }

    private var key: some View {
        Text("通道")
            .font(.subheadline)
            .foregroundStyle(CuvenColor.textSecondary)
    }

    private var chipView: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xxs) {
            Image(systemName: "antenna.radiowaves.left.and.right")
                .imageScale(.small)
                .symbolEffect(.bounce, value: reduceMotion ? "" : session)
            Text(chip)
                .lineLimit(1)
        }
        .cuvenFont(.chip, color: CuvenColor.neutralText)
        // A value chip with a leading symbol: 2 pt less on the symbol side (GUIDELINES-UI §3.2).
        .padding(.leading, ValueChip.sidePadding - Space.hair)
        .padding(.trailing, ValueChip.sidePadding)
        .padding(.vertical, Space.xxs)
        .background(CuvenColor.neutralBG, in: Capsule())
    }
}

// MARK: - c. 加密路径

/// The encrypted path: this device to the server over the carrier; the server to the website is
/// protected by the site's own HTTPS. Reads only the carrier and key exchange, which change with
/// the connection, not with the tick.
struct MonitorPathSection: View {
    @EnvironmentObject private var vpn: VPNController

    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        let carrier = stats.carrier ?? expectedCarrier
        let keyExchange = stats.keyExchange
        let postQuantum = keyExchange?.uppercased().contains("MLKEM") == true
        // The pill names the level of the path's key exchange, so it is tinted (a level, not a
        // state).
        CuvenCard("加密路径", accessory: {
            if postQuantum {
                MonitorStatePill(text: "后量子", tone: .success, glyph: .done, appearance: .tinted)
            } else if keyExchange != nil {
                MonitorStatePill(text: "TLS 1.3", tone: .neutral, glyph: nil, appearance: .tinted)
            } else if carrier == "udp" {
                MonitorStatePill(text: "WireGuard", tone: .neutral, glyph: nil, appearance: .tinted)
            }
        }) {
            FlowDiagram(carrier: CarrierLabel.flowCaption(carrier), postQuantum: postQuantum)
        }
    }

    /// Before the first snapshot: the carrier the displayed server's profile starts with.
    private var expectedCarrier: String? {
        guard !vpn.activeTransportUnknown, let server = vpn.displayedServer else { return nil }
        return CarrierLabel.expected(vpn.activeTransport ?? server.transport, https3: server.https3)
    }
}

// MARK: - d. 流量构成

/// What the bytes on the wire are made of, for Cuven Solomon over HTTP/3 (or TCP in phase 2):
/// the total (metricXL), 12, the stacked bar spanning K2 → K4, 12, and one legend row per part
/// (dot on K2, value on K4; GUIDELINES-UI §2.3 "Stacked bar"). Hidden when there is no
/// composition.
struct MonitorCompositionSection: View {
    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        if let composition = stats.composition {
            let total = TrafficFormat.bytes(composition.totalWireBytes)
            CuvenCard("流量构成", accessory: { ValueChip("本次连接") }) {
                VStack(alignment: .leading, spacing: Space.s) {
                    VStack(alignment: .leading, spacing: Space.xxs) {
                        Text("合计")
                            .cuvenFont(.rowDetail)
                        MetricValue(total.value, unit: total.unit, numericValue: Double(composition.totalWireBytes),
                                    style: .metricXL)
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(Text("合计"))
                    .accessibilityValue(Text("\(total.value) \(TrafficFormat.spokenUnit(total.unit))"))
                    .accessibilityAddTraits(.updatesFrequently)

                    StackedBar(composition.segments.map(Self.barSegment))

                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(composition.segments) { segment in
                            LegendRow(label: segment.label, color: Self.color(segment.part),
                                      value: TrafficFormat.percent(segment.fraction),
                                      numericValue: segment.fraction * 100)
                        }
                    }

                    Text(footer(composition))
                        .cuvenFont(.caption)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    /// Bar widths in steps of half a percent, so the bar only animates when the mix really
    /// shifts, not on every byte (GUIDELINES-UI §5.2 `meter`). A nonzero part never drops to 0.
    private static func barSegment(_ segment: TrafficComposition.Segment) -> StackedBar.Segment {
        let steps = (segment.fraction * 200).rounded()
        let value = segment.bytes > 0 ? max(steps, 1) : 0
        return StackedBar.Segment(id: segment.part.rawValue, label: segment.label, value: value,
                                  color: color(segment.part))
    }

    private static func color(_ part: TrafficComposition.Part) -> Color {
        switch part {
        case .payload: CuvenColor.dataPayload
        case .padding: CuvenColor.dataPadding
        case .cover: CuvenColor.dataCover
        case .overhead: CuvenColor.dataOverhead
        }
    }

    private func footer(_ composition: TrafficComposition) -> String {
        Self.footer(composition, protection: stats.snapshot?.protection, carrier: stats.carrier)
    }

    /// The footer text. 「流量混淆：{level}」 names the effective level the extension reports
    /// (strong runs as balanced in Low Data Mode).
    static func footer(_ composition: TrafficComposition, protection: TunnelStatsSnapshot.Protection?,
                       carrier: String?) -> String {
        let level = protection?.obfuscation.flatMap(ObfuscationLevel.init(rawValue:))
        let levelText = level.map { "流量混淆：\($0.title)。" } ?? ""
        guard composition.hasObfuscationTraffic else {
            let carrierOverhead = carrier == "tcp" ? "TLS" : "QUIC"
            let overhead = composition.paddingReported
                ? "「协议开销」包括 WireGuard、Cuven Solomon 封装和 \(carrierOverhead) 的开销。"
                : "「协议开销与填充」包括 WireGuard、Cuven Solomon 封装、填充和 \(carrierOverhead) 的开销。"
            return overhead + levelText + "数据只在本机计算。"
        }
        var text = "填充和掩护流量用来隐藏报文大小和时序特征，会多用流量。\(levelText)"
        if protection?.relayCover == 0, let level, level != .off {
            text += "服务器未升级：只混淆上行流量。"
        }
        return text + "数据只在本机计算。"
    }
}

// MARK: - e. 保护

/// The live checklist from the snapshot; before the first snapshot, the configuration's rows
/// under 「正在读取统计…」.
struct MonitorLiveProtectionSection: View {
    let fallback: ProtectionSummary?

    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        if let summary {
            MonitorProtectionCard(summary: summary)
        }
    }

    private var summary: ProtectionSummary? {
        if let snapshot = stats.snapshot {
            return ProtectionStatus.live(snapshot)
        }
        guard let fallback else { return nil }
        return ProtectionSummary(rows: fallback.rows, enabledCount: fallback.enabledCount,
                                 header: MonitorTileContent.readingFootnote, configured: true)
    }
}

/// The 保护 card: header strip with the count (or 「未连接 · 下次连接时生效」) and one checklist row
/// per protection, each with a StatusGlyph pill. A redraw with unchanged rows never restarts the
/// glyphs' drawing.
struct MonitorProtectionCard: View {
    let summary: ProtectionSummary

    var body: some View {
        CuvenCard("保护", accessory: {
            MonitorStatePill(text: summary.header, tone: headerTone, glyph: nil)
        }) {
            ProtectionChecklist(summary.rows.map(Self.item))
        }
    }

    private var headerTone: StatusTone {
        if summary.configured { return .neutral }
        if summary.rows.contains(where: { $0.level == .intercepting }) { return .warning }
        return summary.enabledCount == summary.rows.count ? .success : .neutral
    }

    /// SPEC-UI §8.1: level → tone and glyph; kind → SF Symbol.
    static func item(_ row: ProtectionRow) -> ProtectionChecklist.Item {
        let tone: StatusTone
        let glyph: GlyphState
        switch row.level {
        case .on:
            tone = .success
            glyph = .done
        case .partial:
            tone = .warning
            glyph = .paused
        case .off, .unavailable:
            tone = .neutral
            glyph = .idle
        case .intercepting:
            tone = .warning
            glyph = .blocked
        }
        return ProtectionChecklist.Item(id: row.kind.rawValue, systemImage: symbol(row.kind), title: row.title,
                                        detail: row.detail, pill: row.pill, tone: tone, glyph: glyph)
    }

    static func symbol(_ kind: ProtectionRow.Kind) -> String {
        switch kind {
        case .killSwitch: "shield.checkered"
        case .bypass: "arrow.triangle.branch"
        case .dns: "network"
        case .postQuantum: "atom"
        case .obfuscation: "eye.slash"
        case .ipv6: "6.circle"
        }
    }
}

// MARK: - Connecting and not connected

/// While iOS brings the tunnel up: the connecting glyph and one line of explanation.
struct MonitorConnectingCard: View {
    @ScaledMetric(relativeTo: .title3) private var glyphSize: CGFloat = 24

    var body: some View {
        CuvenCard {
            HStack(alignment: .firstTextBaseline, spacing: Keyline.iconGap) {
                StatusGlyph(.connecting, size: min(glyphSize, MonitorLayout.cardGlyphCap))
                    .cuvenCenterOnFirstLine(of: .title3)
                VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                    Text("正在连接")
                        .cuvenFont(.cardTitle)
                        .foregroundStyle(CuvenColor.textPrimary)
                    Text("连接建立后显示实时数据。")
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// Screenshot 3's pattern: a title, why the page is empty, and one in-card primary button with
/// the same action and rules as the 连接 control (连接, 保存并连接 or 扫描二维码). A disabled
/// button shows its reason under it and as its VoiceOver hint.
struct MonitorNotConnectedCard: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .body) private var glyphBox: CGFloat = 20

    var body: some View {
        let model = HeroConnectModel.make(vpn, heroGlyph: .idle)
        CuvenCard {
            VStack(alignment: .leading, spacing: Space.m) {
                VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                    Text("Cuven Solomon 未连接")
                        .cuvenFont(.cardTitle)
                        .foregroundStyle(CuvenColor.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    Text("连接后在这里查看实时速率、延迟和保护状态。数据只在本机计算，不保存，也不离开设备。")
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                VStack(alignment: .leading, spacing: Space.xs) {
                    styledButton(model)
                        .disabled(!model.enabled)
                        .accessibilityHint(model.enabled ? "" : (model.footnote ?? ""))
                    if let footnote = model.footnote {
                        Text(footnote)
                            .cuvenFont(.reason)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityHidden(!model.enabled)
                    }
                }
                .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.footnote)
            }
        }
    }

    @ViewBuilder
    private func styledButton(_ model: HeroConnectModel) -> some View {
        let button = Button {
            model.action.run(vpn: vpn, router: router)
        } label: {
            label(model)
        }
        // The panel pills of the three pages: dark primary, or grey (VISUAL11 §1.5, one accent).
        button.buttonStyle(PanelButtonStyle(kind: model.style == .prominent ? .primary : .grey,
                                            height: PanelMetrics.largePillHeight, fullWidth: true))
    }

    /// The glyph sits in a fixed box and the title blur-swaps, so the button never changes size.
    private func label(_ model: HeroConnectModel) -> some View {
        HStack(spacing: Space.xs) {
            StatusGlyph(model.glyph, size: min(glyphBox, MonitorLayout.cardGlyphCap),
                        tint: model.style == .prominent ? CuvenColor.onAccent : CuvenColor.textSecondary)
            ZStack {
                Text(model.title)
                    .lineLimit(2)
                    .id(model.title)
                    .transition(Motion.swap(reduceMotion))
            }
        }
        .frame(maxWidth: .infinity)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.title)
    }
}

// MARK: - Shared

/// A state pill whose text blur-swaps when it changes (Reduce Motion: crossfade). States use the
/// dot appearance; levels pass `.tinted`.
struct MonitorStatePill: View {
    let text: String
    let tone: StatusTone
    let glyph: GlyphState?
    var alignment: Alignment = .trailing
    var appearance: StatusPill.Appearance = .dot

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack(alignment: alignment) {
            StatusPill(text, tone: tone, glyph: glyph, appearance: appearance)
                .id(text)
                .transition(Motion.swap(reduceMotion))
        }
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: text)
    }
}
