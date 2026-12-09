import NetworkExtension
import SwiftUI

// The cards of 监控 (MonitorView.swift). Each card reads only the `MonitorDisplay` fields it
// shows, and each live number sits in its own small view, so a tick redraws the numbers that
// changed and nothing else. Numbers use tabular digits in fields whose width is reserved with a
// hidden template, so a value going from 「9.9」 to 「10」 or from KB/s to MB/s never moves
// anything. Nothing here animates on the tick.

// MARK: - Fixed-width fields

/// The widest value `TrafficFormat.speed` and `TrafficFormat.bytes` produce (four characters,
/// one of them a dot); reserved so the field never changes width.
private let valueTemplate = "000.0"

/// A number right-aligned in a field as wide as `template`, then its unit in a field as wide as
/// the widest of `units`. Unknown reads 「—」 with the unit field kept empty.
private struct MonitorFixedValue: View {
    let value: String?
    let unit: String?
    let units: [String]
    let valueFont: Font
    let unitFont: Font
    var valueColor: Color = CuvenColor.panelText
    var unitColor: Color = CuvenColor.panelTextSecondary

    var body: some View {
        // The reserved fields while they fit; at the largest text sizes the value and its unit
        // wrap onto two lines instead of being clipped. Which one fits depends on the text size,
        // not on the value, so the choice never changes on a tick.
        ViewThatFits(in: .horizontal) {
            fixed
            wrapping
        }
    }

    private var fixed: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xxs) {
            ZStack(alignment: .trailing) {
                Text(verbatim: valueTemplate)
                    .hidden()
                Text(verbatim: value ?? "—")
                    .foregroundStyle(value == nil ? CuvenColor.panelTextTertiary : valueColor)
            }
            .font(valueFont)
            ZStack(alignment: .leading) {
                ForEach(units, id: \.self) { unit in
                    Text(verbatim: unit)
                        .hidden()
                }
                Text(verbatim: value == nil ? "" : (unit ?? ""))
                    .foregroundStyle(unitColor)
            }
            .font(unitFont)
        }
        .monospacedDigit()
        .lineLimit(1)
        .fixedSize()
    }

    private var wrapping: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(verbatim: value ?? "—")
                .font(valueFont)
                .foregroundStyle(value == nil ? CuvenColor.panelTextTertiary : valueColor)
            if let unit, value != nil {
                Text(verbatim: unit)
                    .font(unitFont)
                    .foregroundStyle(unitColor)
            }
        }
        .monospacedDigit()
        .fixedSize(horizontal: false, vertical: true)
    }
}

private let byteUnits = ["B", "KB", "MB", "GB", "TB"]

// MARK: - 1. 状态

/// Connected or not, the server and the time connected. The dot and the words change only with
/// the connection; the uptime is its own view.
struct MonitorStatusCard: View {
    let display: MonitorDisplay

    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        let look = MonitorStatusLook(display.state)
        PanelCard(.content) {
            VStack(alignment: .leading, spacing: Space.xs) {
                HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                    Circle()
                        .fill(look.dot)
                        .frame(width: 10, height: 10)
                        .cuvenCenterOnFirstLine(of: .title3)
                        .accessibilityHidden(true)
                    Text(look.title)
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(CuvenColor.panelText)
                        .lineLimit(1)
                    Spacer(minLength: Space.s)
                    MonitorUptimeText(display: display)
                }
                Text(vpn.displayedServer?.title ?? "未添加服务器")
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// The words and dot of each state. Status is never colour alone: every state has its words.
struct MonitorStatusLook {
    let title: String
    let dot: Color

    init(_ state: MonitorState) {
        switch state {
        case .notConnected:
            title = "未连接"
            dot = CuvenColor.neutral
        case .connecting:
            title = "正在连接…"
            dot = CuvenColor.neutral
        case .reconnecting:
            title = "正在重新连接…"
            dot = CuvenColor.warning
        case .waiting, .live, .quiet:
            title = "已连接"
            dot = CuvenColor.success
        }
    }
}

/// 「1:23:45」 since iOS reported the connection; 「—」 otherwise. Width follows the digits only.
private struct MonitorUptimeText: View {
    let display: MonitorDisplay

    var body: some View {
        let uptime = display.uptime
        Text(verbatim: uptime.map(TrafficFormat.duration) ?? "—")
            .font(.body)
            .monospacedDigit()
            .foregroundStyle(uptime == nil ? CuvenColor.panelTextTertiary : CuvenColor.panelTextSecondary)
            .lineLimit(1)
            .fixedSize()
            .accessibilityLabel(Text(uptime.map { "已连接 \(TrafficFormat.duration($0))" } ?? ""))
    }
}

// MARK: - 2. 速度

enum MonitorDirection {
    case down, up

    var title: String { self == .down ? "下载" : "上传" }
    var systemImage: String { self == .down ? "arrow.down" : "arrow.up" }
    var color: Color { self == .down ? CuvenColor.dataDownload : CuvenColor.dataUpload }
}

/// Down and up now, the chart of the last 60 seconds and one caption line.
struct MonitorSpeedSection: View {
    let display: MonitorDisplay

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @ScaledMetric(relativeTo: .body) private var chartHeight: CGFloat = 112

    var body: some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.m))
            : AnyLayout(HStackLayout(alignment: .top, spacing: Space.m))
        PanelSection("速度") {
            PanelCard(.content) {
                VStack(alignment: .leading, spacing: Space.m) {
                    layout {
                        MonitorSpeedValue(direction: .down, display: display)
                        MonitorSpeedValue(direction: .up, display: display)
                    }
                    MonitorChart(display: display)
                        .frame(height: min(chartHeight, 160))
                    MonitorChartCaption(display: display)
                }
            }
        }
    }
}

/// One direction: the coloured arrow and its word, then the speed in a fixed field.
private struct MonitorSpeedValue: View {
    let direction: MonitorDirection
    let display: MonitorDisplay

    var body: some View {
        let rate = direction == .down ? display.down : display.up
        let formatted = rate.map(TrafficFormat.speed)
        VStack(alignment: .leading, spacing: Space.xxs) {
            HStack(spacing: Space.xxs) {
                Image(systemName: direction.systemImage)
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(direction.color)
                Text(direction.title)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
            }
            MonitorFixedValue(value: formatted?.value, unit: formatted?.unit, units: TrafficFormat.speedUnits,
                              valueFont: .title.weight(.semibold), unitFont: .subheadline)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("\(direction.title)速度"))
        .accessibilityValue(Text(formatted.map { "\($0.value) \(TrafficFormat.spokenUnit($0.unit))" } ?? "未知"))
        .accessibilityAddTraits(.updatesFrequently)
    }
}

/// The last 60 seconds: a fixed window of 60 slots (new values enter on the right), a grid at
/// 0, half and the top, the top's label above its line. Drawn in one Canvas without animation;
/// hidden from VoiceOver (the values above carry the numbers).
private struct MonitorChart: View {
    let display: MonitorDisplay

    /// Room above the top line for its label.
    @ScaledMetric(relativeTo: .caption2) private var labelBand: CGFloat = 16

    var body: some View {
        let down = display.downSeries
        let up = display.upSeries
        let top = display.scaleTop
        let band = labelBand
        let grid = CuvenColor.panelHairline
        let downColor = MonitorDirection.down.color
        let upColor = MonitorDirection.up.color
        Canvas { context, size in
            let plot = CGRect(x: 0, y: band, width: size.width, height: max(1, size.height - band))
            for fraction in [0.0, 0.5, 1.0] {
                var line = Path()
                let y = plot.maxY - plot.height * fraction
                line.move(to: CGPoint(x: plot.minX, y: y))
                line.addLine(to: CGPoint(x: plot.maxX, y: y))
                context.stroke(line, with: .color(grid),
                               style: StrokeStyle(lineWidth: 1, dash: fraction == 0 ? [] : [3, 4]))
            }
            for run in MonitorChartGeometry.runs(down) {
                let points = run.map { MonitorChartGeometry.point($0, in: plot, top: top) }
                context.fill(MonitorChartGeometry.area(points, baseline: plot.maxY), with: .color(downColor.opacity(0.14)))
                context.stroke(MonitorChartGeometry.line(points), with: .color(downColor),
                               style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
            }
            for run in MonitorChartGeometry.runs(up) {
                let points = run.map { MonitorChartGeometry.point($0, in: plot, top: top) }
                context.stroke(MonitorChartGeometry.line(points), with: .color(upColor),
                               style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
            }
        }
        .overlay(alignment: .topLeading) {
            Text(verbatim: MonitorScale.label(top))
                .font(.caption2)
                .monospacedDigit()
                .foregroundStyle(CuvenColor.panelTextTertiary)
                .lineLimit(1)
                .fixedSize()
        }
        .accessibilityHidden(true)
    }
}

/// Where the series' points go. A run is a stretch of consecutive known values; a single known
/// value between gaps still draws as a short flat stroke.
enum MonitorChartGeometry {
    struct Slot: Equatable {
        let index: Int
        let value: Double
    }

    static func runs(_ values: [Double?]) -> [[Slot]] {
        var runs: [[Slot]] = []
        var current: [Slot] = []
        for (index, value) in values.enumerated() {
            if let value {
                current.append(Slot(index: index, value: value))
            } else if !current.isEmpty {
                runs.append(current)
                current = []
            }
        }
        if !current.isEmpty {
            runs.append(current)
        }
        return runs
    }

    /// Slot `index` of `TickSeries.capacity` across the plot; values above the top are clipped.
    static func point(_ slot: Slot, in plot: CGRect, top: Double) -> CGPoint {
        let span = Double(max(1, TickSeries.capacity - 1))
        let x = plot.minX + plot.width * CGFloat(Double(slot.index) / span)
        let share = top > 0 ? min(max(slot.value / top, 0), 1) : 0
        return CGPoint(x: x, y: plot.maxY - plot.height * CGFloat(share))
    }

    static func line(_ points: [CGPoint]) -> Path {
        var path = Path()
        guard let first = points.first else { return path }
        path.move(to: first)
        if points.count == 1 {
            path.addLine(to: CGPoint(x: first.x + 1, y: first.y))
        }
        for point in points.dropFirst() {
            path.addLine(to: point)
        }
        return path
    }

    static func area(_ points: [CGPoint], baseline: CGFloat) -> Path {
        var path = Path()
        guard let first = points.first, let last = points.last, points.count > 1 else { return path }
        path.move(to: CGPoint(x: first.x, y: baseline))
        for point in points {
            path.addLine(to: point)
        }
        path.addLine(to: CGPoint(x: last.x, y: baseline))
        path.closeSubpath()
        return path
    }
}

/// The line under the chart: what it shows, or calmly why it shows nothing new.
private struct MonitorChartCaption: View {
    let display: MonitorDisplay

    var body: some View {
        Text(Self.text(display.state))
            .font(.footnote)
            .foregroundStyle(CuvenColor.panelTextSecondary)
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    static func text(_ state: MonitorState) -> String {
        switch state {
        case .notConnected: "连接后显示速度"
        case .connecting: "连接后显示速度"
        case .waiting: "正在获取数据…"
        case .live: "最近 60 秒"
        case .reconnecting: "正在重新连接，暂无流量"
        case .quiet: "暂时读不到实时数据"
        }
    }
}

// MARK: - 3. 本次用量

/// Data downloaded and uploaded in this connection.
struct MonitorUsageSection: View {
    let display: MonitorDisplay

    var body: some View {
        PanelSection("本次用量") {
            PanelCard {
                MonitorUsageRow(direction: .down, display: display)
                MonitorUsageRow(direction: .up, display: display)
            }
        }
    }
}

private struct MonitorUsageRow: View {
    let direction: MonitorDirection
    let display: MonitorDisplay

    var body: some View {
        let bytes = direction == .down ? display.downloaded : display.uploaded
        let formatted = bytes.map(TrafficFormat.bytes)
        PanelRow(PanelRowText(title: direction == .down ? "已下载" : "已上传")) {
            MonitorFixedValue(value: formatted?.value, unit: formatted?.unit, units: byteUnits,
                              valueFont: .body, unitFont: .body,
                              valueColor: CuvenColor.panelTextSecondary)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(direction == .down ? "已下载" : "已上传"))
        .accessibilityValue(Text(formatted.map { "\($0.value) \(TrafficFormat.spokenUnit($0.unit))" } ?? "未知"))
    }
}

// MARK: - 4. 保护

/// The running mode and the trackers blocked; the report opens as a sheet. Both rows are always
/// there. Each protection's own state is in 详细信息.
struct MonitorProtectionSection: View {
    let display: MonitorDisplay

    @EnvironmentObject private var vpn: VPNController
    @State private var showsReport = false

    private var shield: PrivacyShieldModel { PrivacyShieldModel.shared }

    private var connected: Bool { display.state.connected }

    var body: some View {
        let card = trackerCard
        PanelSection("保护") {
            PanelCard {
                PanelRow(PanelRowText(title: "模式")) {
                    PanelValueText(modeValue)
                }
                if CoreFeatures.trackerShield {
                    PanelButtonRow("追踪器拦截", value: card.headline) {
                        showsReport = true
                    }
                }
            }
        }
        .task(id: connected) {
            // The names of the shield's catalogue, once per connection.
            if connected, CoreFeatures.trackerShield { await shield.refresh(vpn: vpn) }
        }
        .sheet(isPresented: $showsReport) {
            NavigationStack {
                PrivacyReportView(card: trackerCard, deliveryNote: shield.deliveryNote,
                                  onPause: { Task { await shield.pause(vpn: vpn) } }) { id, allowed in
                    Task { await shield.setAllowed(id, allowed, strict: trackerCard.strict, vpn: vpn) }
                }
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("完成") { showsReport = false }
                    }
                }
            }
        }
    }

    /// The mode the running session was started with (its saved profile); 「—」 when not
    /// connected.
    private var modeValue: String {
        let profile = vpn.configuredProfile
        return MonitorProtectionMode.title(connected: connected, smartMode: profile?.smartMode,
                                           highSecurity: profile?.highSecurity)
    }

    private var trackerCard: PrivacyReportCard {
        let profile = vpn.configuredProfile
        return .make(report: display.privacy, connected: connected, enabled: profile?.trackerBlocking ?? false,
                     settings: vpn.trackerSettings, session: shield.sessionAllowed,
                     strict: profile?.highSecurity ?? false, alwaysOn: profile?.alwaysOn ?? false,
                     dnsPath: display.dnsPath, name: shield.name)
    }
}

// MARK: - 5. 详细信息

/// Everything else, folded and closed by default: one row each, in plain words.
struct MonitorDetailsSection: View {
    let display: MonitorDisplay

    @State private var disclosure = PanelDisclosureState()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        PanelCard {
            Button {
                PanelDisclosure.toggle($disclosure, reduceMotion: reduceMotion)
            } label: {
                PanelRow(PanelRowText(title: "详细信息")) {
                    PanelDisclosureChevron(expanded: disclosure.expanded)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(PanelRowButtonStyle())
            .accessibilityValue(disclosure.expanded ? "已展开" : "已收起")
            .accessibilityHint("显示线路、延迟、加密和各项保护")
            if disclosure.expanded {
                MonitorDetailRows(display: display)
                    .panelDisclosureContent(disclosure, reduceMotion: reduceMotion)
            }
        }
    }
}

private struct MonitorDetailRows: View {
    let display: MonitorDisplay

    @EnvironmentObject private var router: AppRouter

    private var stats: TunnelStatsModel { TunnelStatsModel.shared }

    var body: some View {
        let details = display.details
        VStack(alignment: .leading, spacing: 0) {
            valueRow("线路", details.line)
            MonitorLatencyRow(display: display)
            valueRow("加密", details.encryption)
            valueRow("断线重连", details.reconnects)
            valueRow("网络切换", details.networkChanges)
            ForEach(details.protections) { row in
                valueRow(row.title, row.value)
            }
            PanelRow(PanelRowText(title: "实时数据", description: dataDetail)) {
                PanelValueText(dataValue)
            }
            PanelButtonRow("查看诊断") {
                router.showSecurity(.diagnostics)
            }
        }
    }

    private func valueRow(_ title: String, _ value: String) -> some View {
        PanelRow(PanelRowText(title: title)) {
            PanelValueText(value)
        }
    }

    /// How the figures arrive: 「正常」, 「备用方式」 (the keychain mailbox) or 「暂时读不到」.
    private var dataValue: String {
        switch display.state {
        case .notConnected, .connecting: "未连接"
        case .waiting: "正在获取"
        case .quiet: "暂时读不到"
        case .live, .reconnecting: stats.channel == .mailbox ? "备用方式" : "正常"
        }
    }

    private var dataDetail: String? {
        if display.state == .quiet {
            if SigningState.shared.blocksMessages { return "签名不允许读取统计" }
            return stats.lastFailure?.reason ?? stats.mailboxLine?.text
        }
        return stats.channel == .mailbox ? stats.mailboxLine?.text : nil
    }
}

/// 「42 ms」; its own view, since it changes with most replies.
private struct MonitorLatencyRow: View {
    let display: MonitorDisplay

    var body: some View {
        PanelRow(PanelRowText(title: "延迟")) {
            PanelValueText(TrafficFormat.milliseconds(display.latencyMs))
        }
    }
}
