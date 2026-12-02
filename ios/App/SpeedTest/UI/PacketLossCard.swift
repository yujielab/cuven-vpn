import SwiftUI

/// 丢包测量 (SPEC10 figure 2 and §1):
///
/// - The title 「丢包测量」 with its ⓘ above a solid card.
/// - In the card, 「丢包测试 (n/1,000)」 with the packets measured so far, and a chevron.
/// - A split bar: green for the received share and red for the lost share of the measured
///   packets. On each update only the boundary moves (180 ms), and the centred 「已接收 97%」 is
///   drawn from the same animated value, so the two freeze together when the test ends. A loss
///   above 0 always keeps a narrow red strip.
/// - The chevron expands the details with the card's top as the fixed anchor: the chevron turns,
///   the bottom edge extends in 260 ms, and the details sharpen from a light blur at the moving
///   edge as the space opens. Collapse: the details fade first, then the edge retracts.
/// - Reduce Motion: the boundary and the card's height change at once; the details fade.
///
/// Keep the card top-aligned in its container: it grows downward.
struct PacketLossCard: View {
    private let result: PacketLossResult
    private let throughTunnel: Bool
    private let bytesUsed: Int64
    private let limitedByDataMode: Bool
    private let formatMilliseconds: (Double) -> String

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var expanded = false
    /// 0…1: how much of the details' height is open.
    @State private var reveal: CGFloat = 0
    @State private var detailsOpacity: Double = 0
    @State private var detailsHeight: CGFloat = 0

    init(result: PacketLossResult, throughTunnel: Bool, bytesUsed: Int64 = 0, limitedByDataMode: Bool = false,
         formatMilliseconds: @escaping (Double) -> String = SpeedTestUIFormat.milliseconds) {
        self.result = result
        self.throughTunnel = throughTunnel
        self.bytesUsed = bytesUsed
        self.limitedByDataMode = limitedByDataMode
        self.formatMilliseconds = formatMilliseconds
    }

    init(snapshot: SpeedTestSnapshot, formatMilliseconds: @escaping (Double) -> String = SpeedTestUIFormat.milliseconds) {
        self.init(result: snapshot.packetLoss, throughTunnel: snapshot.throughTunnel, bytesUsed: snapshot.bytesUsed,
                  limitedByDataMode: snapshot.limitedByDataMode, formatMilliseconds: formatMilliseconds)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Layout.labelToCard + Space.xxs) {
            SpeedSectionTitle("丢包测量", topic: .packetLoss(target: result.target))
            VStack(alignment: .leading, spacing: 0) {
                header
                LossSplitBar(received: result.received, lost: result.lost, reduceMotion: reduceMotion)
                    .padding(.horizontal, Layout.cardPaddingH)
                    .padding(.bottom, result.unavailableReason == nil ? Layout.cardPaddingV : Space.xs)
                if let reason = result.unavailableReason {
                    // Skipped on purpose (智能模式 and 高安全模式 drop plain DNS): say why instead of
                    // reading 100 %.
                    Text(reason)
                        .font(.footnote)
                        .foregroundStyle(CuvenColor.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, Layout.cardPaddingH)
                        .padding(.bottom, Layout.cardPaddingV)
                        .transition(.opacity)
                }
                details
                    .fixedSize(horizontal: false, vertical: true)
                    .onGeometryChange(for: CGFloat.self) { proxy in
                        proxy.size.height
                    } action: { height in
                        detailsHeight = height
                    }
                    .opacity(detailsOpacity)
                    .modifier(EdgeReveal(progress: reveal, height: detailsHeight, blurs: !reduceMotion))
                    .allowsHitTesting(expanded)
                    .accessibilityHidden(!expanded)
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
            // Figure 2's white box with a hairline, at the panel family's inner radius (VISUAL11 C13).
            .cuvenSurface(PageRadius.innerShape, fill: PageColor.card)
            .animation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.appear, value: result.unavailableReason)
        }
    }

    // MARK: Header

    private var header: some View {
        Button(action: toggle) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                (Text(verbatim: "丢包测试 ")
                    .font(.body.weight(.medium))
                    + Text(verbatim: SpeedTestUIFormat.countCaption(measured: result.measured, total: result.total))
                    .font(.subheadline.weight(.semibold))
                    .monospacedDigit())
                    .foregroundStyle(CuvenColor.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: Space.xs)
                CuvenChevron(direction: .down, expanded: expanded)
                    .animation(reduceMotion ? nil : SpeedMotion.expand, value: expanded)
            }
            .padding(.horizontal, Layout.cardPaddingH)
            .padding(.vertical, Space.s)
            .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget + Space.xs, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(verbatim: "丢包测试，已测 \(SpeedTestUIFormat.grouped(result.measured)) 个，共 \(SpeedTestUIFormat.grouped(result.total)) 个"))
        .accessibilityValue(Text(expanded ? "已展开" : "已收起"))
        .accessibilityHint(Text(expanded ? "收起详细信息" : "显示详细信息"))
    }

    private func toggle() {
        if expanded {
            expanded = false
            // The details fade first, then the bottom edge retracts.
            withAnimation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.detailsFade) {
                detailsOpacity = 0
            } completion: {
                guard !expanded else { return }
                if reduceMotion {
                    reveal = 0
                } else {
                    withAnimation(SpeedMotion.expand) { reveal = 0 }
                }
            }
        } else {
            expanded = true
            if reduceMotion {
                reveal = 1
                withAnimation(SpeedMotion.reduced) { detailsOpacity = 1 }
            } else {
                detailsOpacity = 1
                withAnimation(SpeedMotion.expand) { reveal = 1 }
            }
        }
    }

    // MARK: Details

    private var details: some View {
        VStack(alignment: .leading, spacing: 0) {
            Hairline()
            LossDetailRow("已发送", value: SpeedTestUIFormat.grouped(result.sent))
            rowSeparator
            LossDetailRow("已接收", value: SpeedTestUIFormat.grouped(result.received))
            rowSeparator
            LossDetailRow("丢失", value: lostText)
            rowSeparator
            LossDetailRow("超时", value: "\(Int(result.timeout.rounded())) 秒")
            rowSeparator
            LossDetailRow("目标", value: "\(result.target) · \(throughTunnel ? "经隧道" : "直连")",
                          footnote: result.target == PacketLossResult().target ? nil : "1.1.1.1 不可用，改测隧道使用的 DNS 服务器")
            rowSeparator
            LossDetailRow("往返中位数", value: result.medianRTTMs.map { "\(formatMilliseconds($0)) ms" } ?? "–")
            if bytesUsed > 0 {
                rowSeparator
                LossDetailRow("本次测速用量", value: SpeedTestUIFormat.megabytes(bytesUsed),
                              footnote: limitedByDataMode ? "低数据模式下已降低用量上限" : nil)
            }
        }
        .padding(.bottom, Space.xxs)
    }

    private var rowSeparator: some View {
        Hairline().padding(.leading, Layout.cardPaddingH)
    }

    private var lostText: String {
        guard result.lost > 0, let ratio = result.lossRatio else { return SpeedTestUIFormat.grouped(result.lost) }
        return "\(SpeedTestUIFormat.grouped(result.lost))（\(LossBarGeometry.percentNumber(ratio))%）"
    }
}

// MARK: - Split bar

private struct LossSplitBar: View {
    let received: Int
    let lost: Int
    let reduceMotion: Bool

    @ScaledMetric(relativeTo: .subheadline) private var minHeight: CGFloat = 46

    private var fraction: Double? {
        LossBarGeometry.receivedFraction(received: received, lost: lost)
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: Radius.barEnd, style: .continuous)
        ZStack {
            if let fraction {
                LossBarPart(fraction: fraction, side: .received)
                    .fill(CuvenColor.lossReceived)
                LossBarPart(fraction: fraction, side: .lost)
                    .fill(CuvenColor.lossLost)
            } else {
                shape.fill(PageColor.inner)
            }
            LossBarCaption(fraction: fraction ?? 1, known: fraction != nil)
                .padding(.horizontal, Space.xs)
                .padding(.vertical, Space.xxs)
        }
        .frame(maxWidth: .infinity, minHeight: minHeight)
        .clipShape(shape)
        .animation(reduceMotion ? nil : SpeedMotion.boundary, value: fraction)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("已接收"))
        .accessibilityValue(Text(verbatim: fraction.map { "\(LossBarGeometry.percentNumber($0))%" } ?? "尚未测得"))
        .accessibilityAddTraits(.updatesFrequently)
    }
}

/// The green (leading) or red (trailing) part of the bar; only the boundary between them moves.
private struct LossBarPart: Shape {
    enum Side { case received, lost }

    var fraction: Double
    let side: Side

    var animatableData: Double {
        get { fraction }
        set { fraction = newValue }
    }

    func path(in rect: CGRect) -> Path {
        let widths = LossBarGeometry.widths(fraction: fraction, width: rect.width)
        switch side {
        case .received:
            return Path(CGRect(x: rect.minX, y: rect.minY, width: widths.received, height: rect.height))
        case .lost:
            return Path(CGRect(x: rect.maxX - widths.lost, y: rect.minY, width: widths.lost, height: rect.height))
        }
    }
}

/// 「已接收」 over the percentage, drawn from the bar's animated value.
private struct LossBarCaption: View, Animatable {
    var fraction: Double
    let known: Bool

    var animatableData: Double {
        get { fraction }
        set { fraction = newValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            Text("已接收")
                .font(.subheadline.weight(.semibold))
            Text(verbatim: known ? "\(LossBarGeometry.percentNumber(fraction))%" : "–")
                .font(.footnote.weight(.medium))
                .monospacedDigit()
                .opacity(known ? 0.85 : 1)
        }
        .foregroundStyle(known ? Color.white : CuvenColor.textSecondary)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: - Detail rows

/// Key on the content keyline, value on the trailing keyline; the value goes under the key when
/// the pair does not fit (accessibility sizes).
private struct LossDetailRow: View {
    let key: String
    let value: String
    let footnote: String?

    init(_ key: String, value: String, footnote: String? = nil) {
        self.key = key
        self.value = value
        self.footnote = footnote
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: Space.m) {
                keyText
                Spacer(minLength: Space.s)
                valueStack(.trailing)
            }
            VStack(alignment: .leading, spacing: Space.xxs) {
                keyText
                valueStack(.leading)
            }
        }
        .padding(.horizontal, Layout.cardPaddingH)
        .padding(.vertical, Layout.compactRowPaddingV)
        .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var keyText: some View {
        Text(verbatim: key)
            .font(.subheadline)
            .foregroundStyle(CuvenColor.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func valueStack(_ alignment: HorizontalAlignment) -> some View {
        VStack(alignment: alignment, spacing: Space.hair) {
            Text(verbatim: value)
                .font(.subheadline)
                .monospacedDigit()
                .foregroundStyle(CuvenColor.textPrimary)
                .multilineTextAlignment(alignment == .trailing ? .trailing : .leading)
            if let footnote {
                Text(verbatim: footnote)
                    .cuvenFont(.caption)
                    .multilineTextAlignment(alignment == .trailing ? .trailing : .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

// MARK: - Edge reveal

/// Shows the top `progress` of the content (natural height `height`), anchored at the top. While
/// it opens, the 24 pt above the moving edge come from a blurred copy, so new content is soft at
/// the edge and sharpens as the space opens; fully open, only the sharp content remains.
private struct EdgeReveal: ViewModifier, Animatable {
    var progress: CGFloat
    let height: CGFloat
    let blurs: Bool

    var animatableData: CGFloat {
        get { progress }
        set { progress = newValue }
    }

    func body(content: Content) -> some View {
        let open = min(max(progress, 0), 1)
        let blur = blurs ? RevealGeometry.edgeBlur(progress: open) : 0
        let stops = RevealGeometry.bandStops(progress: open, height: height)
        return ZStack(alignment: .top) {
            if blur > 0.05, open > 0 {
                content
                    .mask {
                        LinearGradient(stops: [
                            .init(color: .black, location: 0),
                            .init(color: .black, location: stops.fadeStart),
                            .init(color: .clear, location: stops.edge),
                        ], startPoint: .top, endPoint: .bottom)
                    }
                content
                    .blur(radius: blur)
                    .mask {
                        LinearGradient(stops: [
                            .init(color: .clear, location: stops.fadeStart),
                            .init(color: .black, location: stops.edge),
                        ], startPoint: .top, endPoint: .bottom)
                    }
                    .accessibilityHidden(true)
            } else {
                content
            }
        }
        .frame(height: height * open, alignment: .top)
        .clipped()
    }
}
