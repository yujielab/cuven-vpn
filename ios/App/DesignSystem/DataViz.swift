import Charts
import SwiftUI

// Data presentation (DESIGN-UI §3.4, §2.2): stat tiles, big-number legends, the composition bar,
// the throughput chart and the encrypted-path diagram. Numbers use tabular digits and roll on
// change; units sit on the number's baseline at about half its size.

// MARK: - Metric value

/// A big number with its unit on the same baseline (`HStack(alignment: .firstTextBaseline)`,
/// 2 pt apart, 3 at metricXL). When the pair does not fit, the number shrinks to 80 % and then
/// the unit wraps under it; the number itself is never truncated.
struct MetricValue: View {
    private let value: String
    private let unit: String?
    private let numericValue: Double?
    private let style: CuvenTextStyle

    init(_ value: String, unit: String? = nil, numericValue: Double? = nil, style: CuvenTextStyle = .metricL) {
        self.value = value
        self.unit = unit
        self.numericValue = numericValue
        self.style = style
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: style == .metricXL ? 3 : Space.hair) {
                number
                unitText
            }
            VStack(alignment: .leading, spacing: 0) {
                number
                unitText
            }
        }
    }

    @ViewBuilder
    private var number: some View {
        // Condensed numerals only: a value without a number (a protocol name) keeps the
        // standard width. A live number ticks only its changed glyphs.
        if numericValue != nil {
            TickValue(value)
                .cuvenFont(style)
                .foregroundStyle(CuvenColor.textPrimary)
        } else {
            Text(value)
                .cuvenFont(style == .metricL ? .metricText : style)
                .foregroundStyle(CuvenColor.textPrimary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
    }

    @ViewBuilder
    private var unitText: some View {
        if let unit, !unit.isEmpty {
            Text(unit)
                .cuvenFont(.metricUnit)
                .lineLimit(1)
        }
    }
}

/// Spoken forms of the units the monitor uses, for VoiceOver.
enum SpokenUnit {
    static func spoken(_ unit: String?) -> String {
        guard let unit else { return "" }
        switch unit {
        case "B/s": return "字节每秒"
        case "KB/s": return "千字节每秒"
        case "MB/s": return "兆字节每秒"
        case "GB/s": return "吉字节每秒"
        case "B": return "字节"
        case "KB": return "千字节"
        case "MB": return "兆字节"
        case "GB": return "吉字节"
        case "TB": return "太字节"
        case "ms": return "毫秒"
        case "%": return "百分比"
        default: return unit
        }
    }
}

// MARK: - Stat tile

/// A solid tile (GUIDELINES-UI §2.3 "Stat tile"): radius 20, surface and ring, min 88 tall, 16 pt
/// sides and 14 pt top and bottom. The label sits top-left on the tile's K2, the optional symbol
/// top-right on its K4, centered on the label's first line; the metricL value 8 pt under the
/// label with its unit on the baseline; an optional footnote under it. One VoiceOver element
/// that updates frequently.
struct StatTile: View {
    private let label: String
    private let value: String
    private let unit: String?
    private let footnote: String?
    private let systemImage: String?
    private let numericValue: Double?

    init(_ label: String, value: String, unit: String?, footnote: String? = nil,
         systemImage: String? = nil, numericValue: Double? = nil) {
        self.label = label
        self.value = value
        self.unit = unit
        self.footnote = footnote
        self.systemImage = systemImage
        self.numericValue = numericValue
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
                Text(label)
                    .cuvenFont(.rowDetail)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.body)
                        .foregroundStyle(CuvenColor.textTertiary)
                        .cuvenCenterOnFirstLine(of: .subheadline)
                        .accessibilityHidden(true)
                }
            }
            MetricValue(value, unit: unit, numericValue: numericValue, style: .metricL)
            if let footnote {
                Text(footnote)
                    .cuvenFont(.caption)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, Layout.cardPaddingH)
        .padding(.vertical, Layout.tilePaddingV)
        .frame(maxWidth: .infinity, minHeight: Layout.tileMinHeight, alignment: .topLeading)
        .cuvenSurface(Radius.tileShape)
        .cuvenScrollDepth()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(label))
        .accessibilityValue(Text(spokenValue))
        .accessibilityAddTraits(.updatesFrequently)
    }

    private var spokenValue: String {
        let unitText = SpokenUnit.spoken(unit)
        let main = unitText.isEmpty ? value : "\(value) \(unitText)"
        guard let footnote, !footnote.isEmpty else { return main }
        return "\(main)，\(footnote)"
    }
}

// MARK: - Legend row

/// A legend row under a stacked bar (GUIDELINES-UI §2.3 "Stacked bar"): an 8 pt dot on K2, the
/// label 16 pt after the keyline (dot 8 + gap 8), the value right-aligned on K4 in tabular
/// digits. The dot is the legend; the label carries the meaning (never color alone). When the
/// pair does not fit, the value goes under the label.
struct LegendRow: View {
    private let label: String
    private let color: Color
    private let value: String
    private let numericValue: Double?

    init(label: String, color: Color, value: String, numericValue: Double? = nil) {
        self.label = label
        self.color = color
        self.value = value
        self.numericValue = numericValue
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            Circle()
                .fill(color)
                .frame(width: Space.xs, height: Space.xs)
                .cuvenCenterOnFirstLine(of: .subheadline)
                .accessibilityHidden(true)
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: Layout.controlGap) {
                    labelText
                    Spacer(minLength: 0)
                    valueText
                }
                VStack(alignment: .leading, spacing: Space.xxs) {
                    labelText
                    valueText
                }
            }
        }
        .padding(.vertical, Space.xs)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var labelText: some View {
        Text(label)
            .cuvenFont(.rowDetail)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private var valueText: some View {
        if numericValue != nil {
            TickValue(value)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(CuvenColor.textPrimary)
        } else {
            Text(value)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(CuvenColor.textPrimary)
                .lineLimit(1)
        }
    }
}

// MARK: - Stacked bar

/// A composition bar (GUIDELINES-UI §2.3): 12 pt tall, spanning K2 → K4, widths proportional to
/// the values, 2 pt seams, 4 pt outer ends (block ends, not a capsule), no gradients; zero
/// values draw nothing, any nonzero part is at least 3 pt wide. Widths ease out over 0.3 s.
/// VoiceOver reads every "label percentage".
struct StackedBar: View {
    struct Segment: Identifiable {
        let id: String
        let label: String
        let value: Double
        let color: Color
    }

    private let segments: [Segment]
    private let height: CGFloat
    private let gap: CGFloat = Space.hair

    @Environment(\.accessibilityReduceMotion) var reduceMotion

    init(_ segments: [Segment], height: CGFloat = 12) {
        self.segments = segments
        self.height = height
    }

    var body: some View {
        GeometryReader { proxy in
            let widths = Self.widths(for: visible.map(\.value), total: proxy.size.width, gap: gap, height: height)
            HStack(spacing: gap) {
                ForEach(Array(visible.enumerated()), id: \.element.id) { index, segment in
                    Rectangle()
                        .fill(segment.color)
                        .frame(width: widths[index])
                }
            }
            .frame(width: proxy.size.width, height: height, alignment: .leading)
            .background {
                if visible.isEmpty {
                    Self.endShape.fill(CuvenColor.sunken)
                }
            }
            .clipShape(Self.endShape)
        }
        .frame(height: height)
        .animation(reduceMotion ? nil : Motion.meter, value: segments.map(\.value))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(summary))
    }

    private var visible: [Segment] {
        segments.filter { $0.value > 0 && $0.value.isFinite }
    }

    private static var endShape: RoundedRectangle {
        RoundedRectangle(cornerRadius: Radius.barEnd, style: .continuous)
    }

    private var summary: String {
        let total = visible.reduce(0) { $0 + $1.value }
        guard total > 0 else { return "没有数据" }
        return visible.map { segment in
            let share = segment.value / total
            return "\(segment.label) \(share.formatted(.percent.precision(.fractionLength(0...1))))"
        }
        .joined(separator: "，")
    }

    /// Proportional widths that fill `total` minus the gaps; each part gets at least 3 pt (the
    /// outer parts at least the end radius, so the rounded ends never swallow them). `height` is
    /// kept for callers; the ends no longer depend on it.
    static func widths(for values: [Double], total: CGFloat, gap: CGFloat, height: CGFloat) -> [CGFloat] {
        guard !values.isEmpty else { return [] }
        let count = values.count
        let available = max(0, total - gap * CGFloat(count - 1))
        let minimums: [CGFloat] = values.indices.map { index in
            (index == 0 || index == count - 1) ? max(3, Radius.barEnd) : 3
        }
        let reserved = minimums.reduce(0, +)
        let sum = values.reduce(0, +)
        guard available > reserved, sum > 0 else {
            return values.map { _ in available / CGFloat(count) }
        }
        let spare = available - reserved
        return values.indices.map { index in
            minimums[index] + spare * CGFloat(values[index] / sum)
        }
    }
}

// MARK: - Throughput chart

/// Upload and download rates over the last samples (Swift Charts): two 2 pt lines (上传 purple,
/// 下载 orange, the speed test's colours) with a 10 % wash under 下载, recessive dashed gridlines, three y ticks on the
/// trailing side, no x labels, a two-item legend. Redrawn every second, never animated. Hidden
/// from VoiceOver (the stat tiles carry the numbers); hide it yourself at accessibility text
/// sizes. Fewer than two samples show 「正在收集数据…」.
struct ThroughputChart: View {
    struct Sample: Identifiable {
        /// Monotonic sample index (the x position).
        let id: Int
        /// Bytes per second.
        let up: Double
        let down: Double
    }

    private let samples: [Sample]
    private let format: (Double) -> String
    private let height: CGFloat

    init(samples: [Sample], height: CGFloat = 150,
         format: @escaping (Double) -> String = ThroughputChart.rateLabel) {
        self.samples = samples
        self.height = height
        self.format = format
    }

    /// Oldest first; `up` and `down` are paired by index.
    init(up: [Double], down: [Double], height: CGFloat = 150,
         format: @escaping (Double) -> String = ThroughputChart.rateLabel) {
        let count = min(up.count, down.count)
        let samples = (0..<count).map { Sample(id: $0, up: up[$0], down: down[$0]) }
        self.init(samples: samples, height: height, format: format)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s) {
            HStack(spacing: Space.m) {
                legend("上传", CuvenColor.dataUpload)
                legend("下载", CuvenColor.dataDownload)
            }
            if samples.count < 2 {
                Text("正在收集数据…")
                    .cuvenFont(.caption)
                    .frame(maxWidth: .infinity, minHeight: height)
            } else {
                chart
                    .frame(height: height)
            }
        }
        .transaction { $0.animation = nil }
        .accessibilityHidden(true)
    }

    private var chart: some View {
        let lower = samples.first?.id ?? 0
        let upper = max(samples.last?.id ?? 1, lower + 1)
        let peak = samples.reduce(0) { max($0, $1.up, $1.down) }
        let yMax = max(peak * 1.15, 1)
        return Chart {
            ForEach(samples) { sample in
                AreaMark(x: .value("时间", sample.id), y: .value("下载", sample.down))
                    .foregroundStyle(CuvenColor.dataDownload.opacity(0.1))
                    .interpolationMethod(.monotone)
                LineMark(x: .value("时间", sample.id), y: .value("速率", sample.down),
                         series: .value("方向", "下载"))
                    .foregroundStyle(CuvenColor.dataDownload)
                    .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                    .interpolationMethod(.monotone)
                LineMark(x: .value("时间", sample.id), y: .value("速率", sample.up),
                         series: .value("方向", "上传"))
                    .foregroundStyle(CuvenColor.dataUpload)
                    .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                    .interpolationMethod(.monotone)
            }
        }
        .chartXScale(domain: lower...upper)
        .chartYScale(domain: 0...yMax)
        .chartXAxis(.hidden)
        .chartLegend(.hidden)
        .chartYAxis {
            AxisMarks(position: .trailing, values: .automatic(desiredCount: 3)) { value in
                AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [2, 3]))
                    .foregroundStyle(CuvenColor.hairline)
                AxisValueLabel {
                    Text(format(value.as(Double.self) ?? 0))
                        .font(.caption2)
                        .foregroundStyle(CuvenColor.textTertiary)
                }
            }
        }
    }

    private func legend(_ title: String, _ color: Color) -> some View {
        HStack(spacing: 6) {
            Capsule().fill(color).frame(width: 12, height: 3)
            Text(title).cuvenFont(.caption, color: CuvenColor.textSecondary)
        }
    }

    /// Bytes per second with at most three significant digits: 0 B/s, 512 B/s, 1.02 MB/s.
    nonisolated static func rateLabel(_ bytesPerSecond: Double) -> String {
        let units = ["B/s", "KB/s", "MB/s", "GB/s"]
        var value = max(0, bytesPerSecond)
        var index = 0
        while value >= 1000, index < units.count - 1 {
            value /= 1000
            index += 1
        }
        let digits = value >= 100 || index == 0 ? 0 : (value >= 10 ? 1 : 2)
        return value.formatted(.number.precision(.fractionLength(0...digits))) + " " + units[index]
    }
}

// MARK: - Flow diagram

/// The encrypted path (§2.2 c), with honest semantics: Cuven Solomon encrypts from this device to
/// the server; from the server to the website the site's own HTTPS protects the traffic.
/// Wide: captions under the links. Narrow: captions as a key below the nodes. Accessibility text
/// sizes: a vertical list. One VoiceOver element.
struct FlowDiagram: View {
    private let carrier: String
    private let postQuantum: Bool

    @Environment(\.dynamicTypeSize) var dynamicTypeSize

    init(carrier: String, postQuantum: Bool) {
        self.carrier = carrier
        self.postQuantum = postQuantum
    }

    private var encryptedCaption: String {
        postQuantum ? "\(carrier) · 后量子" : carrier
    }

    private let siteCaption = "由网站的 HTTPS 保护"

    var body: some View {
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                vertical
            } else {
                ViewThatFits(in: .horizontal) {
                    wide
                    narrow
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(spoken))
    }

    private var spoken: String {
        var text = "本机到 Cuven Solomon 服务器：\(carrier) 加密。服务器到网站：由网站的 HTTPS 保护。"
        if postQuantum { text += "密钥交换使用后量子算法。" }
        return text
    }

    private var wide: some View {
        HStack(alignment: .top, spacing: Space.xs) {
            node("iphone", "本机")
            link(encrypted: true, caption: encryptedCaption)
                .frame(minWidth: 120)
            node("server.rack", "Cuven Solomon 服务器", emphasized: true)
            link(encrypted: false, caption: siteCaption)
                .frame(minWidth: 120)
            node("globe", "互联网")
        }
    }

    private var narrow: some View {
        VStack(alignment: .leading, spacing: Space.m) {
            HStack(alignment: .top, spacing: Space.xs) {
                node("iphone", "本机")
                link(encrypted: true, caption: nil)
                node("server.rack", "服务器", emphasized: true)
                link(encrypted: false, caption: nil)
                node("globe", "互联网")
            }
            VStack(alignment: .leading, spacing: Space.xs) {
                key(encrypted: true, text: "本机 → 服务器：\(encryptedCaption)")
                key(encrypted: false, text: "服务器 → 网站：\(siteCaption)")
            }
        }
    }

    private var vertical: some View {
        VStack(alignment: .leading, spacing: Space.s) {
            verticalNode("iphone", "本机")
            key(encrypted: true, text: encryptedCaption)
            verticalNode("server.rack", "Cuven Solomon 服务器")
            key(encrypted: false, text: siteCaption)
            verticalNode("globe", "互联网")
        }
    }

    private func node(_ symbol: String, _ label: String, emphasized: Bool = false) -> some View {
        VStack(spacing: Space.xs) {
            ZStack {
                Circle().fill(CuvenColor.sunken)
                if emphasized {
                    Circle().strokeBorder(CuvenColor.panelAccent, lineWidth: 1.5)
                }
                Image(systemName: symbol)
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(emphasized ? CuvenColor.panelAccent : CuvenColor.textSecondary)
            }
            .frame(width: Keyline.iconWell, height: Keyline.iconWell)
            Text(label)
                .font(.caption)
                .foregroundStyle(CuvenColor.textSecondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: 88)
        }
    }

    private func link(encrypted: Bool, caption: String?) -> some View {
        VStack(spacing: Space.xs) {
            ZStack {
                FlowLine()
                    .stroke(encrypted ? CuvenColor.panelAccent : CuvenColor.textTertiary,
                            style: StrokeStyle(lineWidth: encrypted ? 2 : 1.5, lineCap: .round,
                                               dash: encrypted ? [] : [3, 4]))
                if encrypted {
                    lockBadge
                }
            }
            .frame(height: Keyline.iconWell)
            if let caption {
                Text(caption)
                    .font(.caption2)
                    .foregroundStyle(CuvenColor.textTertiary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(minWidth: 24, maxWidth: .infinity)
    }

    private var lockBadge: some View {
        Image(systemName: "lock.fill")
            .font(.system(size: 9, weight: .bold))
            .foregroundStyle(CuvenColor.onAccent)
            .frame(width: 20, height: 20)
            .background(CuvenColor.panelAccent, in: Circle())
    }

    private func key(encrypted: Bool, text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            FlowLine()
                .stroke(encrypted ? CuvenColor.panelAccent : CuvenColor.textTertiary,
                        style: StrokeStyle(lineWidth: encrypted ? 2 : 1.5, lineCap: .round,
                                           dash: encrypted ? [] : [3, 4]))
                .frame(width: 20, height: 8)
                .cuvenCenterOnFirstLine(of: .caption)
            if encrypted {
                Image(systemName: "lock.fill")
                    .font(.caption2)
                    .foregroundStyle(CuvenColor.panelAccent)
            }
            Text(text)
                .font(.caption)
                .foregroundStyle(CuvenColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func verticalNode(_ symbol: String, _ label: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Keyline.iconGap) {
            Image(systemName: symbol)
                .font(.body)
                .foregroundStyle(CuvenColor.textSecondary)
                .cuvenIconColumn()
            Text(label)
                .font(.body.weight(.medium))
                .foregroundStyle(CuvenColor.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A horizontal line through the middle of its frame.
private struct FlowLine: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.midY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.midY))
        return path
    }
}
