import SwiftUI

/// The live curve under 下载 or 上传 (SPEC10 figure 1 and §3).
///
/// - A fixed x-domain, the phase's `plannedDuration`, so the curve grows to the right over time.
/// - A monotone cubic through the samples (no overshoot), small dots at the samples and a
///   vertical gradient fill fading to clear.
/// - When a sample arrives only the newest segment grows, from the previous sample to the new one
///   (200 ms); everything drawn before stays where it is, so the moment the speed rose stays
///   visible. The first sample's dot appears together with the reading (200 ms).
/// - The y-domain is a "nice" ceiling of 1.1 × the largest sample (VISUAL11 C18) and only grows;
///   when it grows the curve rescales in 240 ms (at once under Reduce Motion).
/// - The plot is 0.18 × the width tall, 64–120 pt (VISUAL11 C15), with no axes, grid or legend.
/// - The p90 line is a grey hairline with 「第 90 百分位」 under its left end; it fades in once the
///   engine reports it.
/// - Before the first sample: one dashed baseline, no p90 and no dots (VISUAL11 §4). When the next
///   test clears the samples, the old curve fades out (160 ms).
/// - Reduce Motion: the newest segment fades in instead of growing.
///
/// Hidden from VoiceOver: the reading above it carries the number.
struct LiveSpeedChart: View {
    private let result: SpeedDirectionResult
    private let tint: Color
    private let fixedHeight: CGFloat?
    private let fillTop: Double
    private let isLive: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @State private var width: CGFloat = 0

    /// - Parameter fillTop: the gradient fill's opacity at the top of the plot in light mode
    ///   (figure 1: 0.55 under 下载, 0.50 under 上传); dark mode uses 0.30.
    ///   - isLive: the phase runs, so the growing end carries the live head.
    init(result: SpeedDirectionResult, tint: Color, height: CGFloat? = nil, fillTop: Double = 0.55,
         isLive: Bool = false) {
        self.result = result
        self.tint = tint
        self.fixedHeight = height
        self.fillTop = fillTop
        self.isLive = isLive
    }

    private var chartHeight: CGFloat { fixedHeight ?? min(max(width * 0.18, 64), 120) }

    var body: some View {
        let duration = Self.domain(result)
        let points = MonotoneCurve.sanitized(result.samples.map { CGPoint(x: $0.time, y: $0.mbps) })
            .filter { Double($0.x) <= duration * 1.0001 }
        let yMax = CGFloat(ChartScale.domain(forMaximum: Double(points.map(\.y).max() ?? 0)))
        ZStack(alignment: .topLeading) {
            if points.isEmpty {
                // Before any data: one dashed baseline (VISUAL11 §4, SP10).
                DashedBaseline()
                    .padding(.bottom, ChartMapping.plotInset)
                    .frame(maxHeight: .infinity, alignment: .bottom)
                    .transition(.opacity)
            } else {
                CurveLayers(points: points, duration: duration, yMax: yMax, tint: tint,
                            fillTop: colorScheme == .dark ? 0.30 : fillTop,
                            lineWidth: colorScheme == .dark ? 2.5 : 2, isLive: isLive, reduceMotion: reduceMotion)
                    .transition(.opacity)
            }
            if let p90 = result.p90, p90.isFinite, !points.isEmpty {
                PercentileRule(value: CGFloat(p90), yMax: yMax, reduceMotion: reduceMotion)
                    .transition(.opacity)
            }
        }
        .frame(height: chartHeight)
        .frame(maxWidth: .infinity)
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { newWidth in
            width = newWidth
        }
        .animation(points.isEmpty ? SpeedMotion.fadeOut : SpeedMotion.appear, value: points.isEmpty)
        .animation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.rescale, value: result.p90 == nil)
        .accessibilityHidden(true)
    }

    /// The fixed x-domain: the phase's planned duration (samples past it are not drawn, so the
    /// drawn curve never moves). Without a plan, the samples' own span.
    static func domain(_ result: SpeedDirectionResult) -> Double {
        if result.plannedDuration > 0, result.plannedDuration.isFinite { return result.plannedDuration }
        return max(result.samples.last?.time ?? 1, 1)
    }
}

/// The fill, the line and the dots, all from one `SpeedCurveShape` geometry so they stay in step.
private struct CurveLayers: View {
    let points: [CGPoint]
    let duration: Double
    let yMax: CGFloat
    let tint: Color
    let fillTop: Double
    let lineWidth: CGFloat
    let isLive: Bool
    let reduceMotion: Bool

    private var count: CGFloat { CGFloat(points.count) }

    var body: some View {
        Group {
            if reduceMotion {
                ZStack {
                    layers(.settled)
                    layers(.newest)
                        .modifier(NewestSegmentOpacity(visible: count))
                }
            } else {
                layers(.grow)
            }
        }
        // The rescale wins when the domain grows with a new sample: the inner modifier sets the
        // transaction last.
        .animation(reduceMotion ? nil : SpeedMotion.rescale, value: yMax)
        .animation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.growth, value: points.count)
    }

    private func layers(_ mode: CurveReveal.Mode) -> some View {
        ZStack {
            shape(.area, mode)
                // Near-linear, as measured on figure 1: the top, about half at the middle, 0 at the
                // baseline.
                .fill(LinearGradient(stops: [
                    .init(color: tint.opacity(fillTop), location: 0),
                    .init(color: tint.opacity(fillTop * 0.51), location: 0.5),
                    .init(color: tint.opacity(0), location: 1),
                ], startPoint: .top, endPoint: .bottom))
            shape(.line, mode)
                .stroke(tint, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round))
            shape(.dots, mode)
                .fill(tint)
            // The live head (VISUAL11 §4, SP6/M14): a 7 pt dot with a 2 pt card-colour ring that
            // travels with the growing end while the phase runs, and fades when it ends.
            ZStack {
                shape(.head, mode, radius: 5.5)
                    .fill(PageColor.card)
                shape(.head, mode, radius: 3.5)
                    .fill(tint)
            }
            // Drawn once: on the growing layer, or on the settled one under Reduce Motion.
            .opacity(isLive && mode == (reduceMotion ? .settled : .grow) ? 1 : 0)
            .animation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.fadeOut, value: isLive)
        }
    }

    private func shape(_ part: SpeedCurveShape.Part, _ mode: CurveReveal.Mode,
                       radius: CGFloat = 2.5) -> SpeedCurveShape {
        SpeedCurveShape(points: points, duration: duration, yMax: yMax, visible: count, part: part, mode: mode,
                        dotRadius: radius)
    }
}

/// Reduce Motion: the newest segment's opacity follows the fraction of `visible`, which animates
/// from n−1 to n when the n-th sample arrives (0 → 1 over the fade, and 0 again once the settled
/// layer includes it).
private struct NewestSegmentOpacity: ViewModifier, Animatable {
    var visible: CGFloat

    var animatableData: CGFloat {
        get { visible }
        set { visible = newValue }
    }

    func body(content: Content) -> some View {
        content.opacity(Double(visible - visible.rounded(.down)))
    }
}

/// One part of the live curve. `visible` (animatable with `yMax`) says how much is drawn: its
/// whole part counts the samples reached, its fraction how far the newest segment has grown.
struct SpeedCurveShape: Shape {
    /// `head`: one dot at the growing end (or the newest sample), for the live head.
    enum Part { case line, area, dots, head }

    var points: [CGPoint]
    var duration: Double
    var yMax: CGFloat
    var visible: CGFloat
    var part: Part
    var mode: CurveReveal.Mode
    var dotRadius: CGFloat = 2.5

    var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(visible, yMax) }
        set {
            visible = newValue.first
            yMax = newValue.second
        }
    }

    func path(in rect: CGRect) -> Path {
        let plot = rect.insetBy(dx: ChartMapping.plotInset, dy: ChartMapping.plotInset)
        let mapping = ChartMapping(rect: plot, duration: duration, yMax: Double(yMax))
        let screen = points.map(mapping.point)
        let reveal = CurveReveal(points: screen, segments: MonotoneCurve.segments(through: screen),
                                 visible: visible, mode: mode)
        var path = Path()
        switch part {
        case .line:
            guard let first = reveal.segments.first else { return path }
            path.move(to: first.p0)
            for segment in reveal.segments {
                path.addCurve(to: segment.p1, control1: segment.c1, control2: segment.c2)
            }
        case .area:
            guard let first = reveal.segments.first, let last = reveal.segments.last else { return path }
            let baseline = mapping.y(0)
            path.move(to: CGPoint(x: first.p0.x, y: baseline))
            path.addLine(to: first.p0)
            for segment in reveal.segments {
                path.addCurve(to: segment.p1, control1: segment.c1, control2: segment.c2)
            }
            path.addLine(to: CGPoint(x: last.p1.x, y: baseline))
            path.closeSubpath()
        case .dots:
            for dot in reveal.dots {
                path.addEllipse(in: CGRect(x: dot.x - dotRadius, y: dot.y - dotRadius,
                                           width: dotRadius * 2, height: dotRadius * 2))
            }
            if let tip = reveal.tip {
                path.addEllipse(in: CGRect(x: tip.x - dotRadius, y: tip.y - dotRadius,
                                           width: dotRadius * 2, height: dotRadius * 2))
            }
            if let scale = reveal.appearingDotScale, let first = screen.first {
                let radius = dotRadius * scale
                path.addEllipse(in: CGRect(x: first.x - radius, y: first.y - radius, width: radius * 2, height: radius * 2))
            }
        case .head:
            if let head = reveal.tip ?? reveal.dots.last {
                path.addEllipse(in: CGRect(x: head.x - dotRadius, y: head.y - dotRadius,
                                           width: dotRadius * 2, height: dotRadius * 2))
            }
        }
        return path
    }
}

/// The grey 90th-percentile hairline across the chart, with its caption under the left end. Both
/// follow the value and the y-domain frame by frame while they animate.
private struct PercentileRule: View {
    let value: CGFloat
    let yMax: CGFloat
    let reduceMotion: Bool

    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

    /// 2 px (a firm hairline, as in figure 1); 1 pt with Increase Contrast.
    private var lineWidth: CGFloat {
        contrast == .increased ? 1 : 2 / max(displayScale, 1)
    }

    var body: some View {
        GeometryReader { proxy in
            ZStack(alignment: .topLeading) {
                RuleShape(value: value, yMax: yMax)
                    .stroke(CuvenColor.speedRule, lineWidth: lineWidth)
                // Over a fill the caption gets a card-colour backing, so it stays ≥ 4.5:1.
                Text("第 90 百分位")
                    .font(.footnote)
                    .foregroundStyle(CuvenColor.textSecondary)
                    .lineLimit(1)
                    .fixedSize()
                    .padding(.vertical, Space.hair)
                    .padding(.horizontal, Space.xxs)
                    .background(PageColor.card.opacity(0.85), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                    .modifier(RuleCaptionOffset(value: value, yMax: yMax, height: proxy.size.height))
            }
        }
        .animation(reduceMotion ? nil : SpeedMotion.rescale, value: value)
        .animation(reduceMotion ? nil : SpeedMotion.rescale, value: yMax)
    }
}

private struct RuleShape: Shape {
    var value: CGFloat
    var yMax: CGFloat

    var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(value, yMax) }
        set {
            value = newValue.first
            yMax = newValue.second
        }
    }

    func path(in rect: CGRect) -> Path {
        let plot = rect.insetBy(dx: ChartMapping.plotInset, dy: ChartMapping.plotInset)
        let y = ChartMapping(rect: plot, duration: 1, yMax: Double(yMax)).y(Double(value))
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: y))
        path.addLine(to: CGPoint(x: rect.maxX, y: y))
        return path
    }
}

/// Puts the caption just under the rule's left end, kept inside the chart.
private struct RuleCaptionOffset: ViewModifier, Animatable {
    var value: CGFloat
    var yMax: CGFloat
    let height: CGFloat

    var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(value, yMax) }
        set {
            value = newValue.first
            yMax = newValue.second
        }
    }

    func body(content: Content) -> some View {
        let plot = CGRect(x: 0, y: ChartMapping.plotInset, width: 1, height: max(0, height - 2 * ChartMapping.plotInset))
        let y = ChartMapping(rect: plot, duration: 1, yMax: Double(yMax)).y(Double(value))
        return content
            .alignmentGuide(.top) { dimensions in
                // Below the rule, or above it when the rule is too close to the bottom.
                let below = y + Space.hair
                let top = below + dimensions.height > height ? y - Space.hair - dimensions.height : below
                return -max(0, top)
            }
    }
}

/// The empty plot's baseline: 1 px, dash 3, gap 5, in the hairline colour.
private struct DashedBaseline: View {
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        let width = HairlineMetrics.width(displayScale: displayScale, contrast: contrast)
        HorizontalLine()
            .stroke(PageColor.hairline, style: StrokeStyle(lineWidth: width, dash: [3, 5]))
            .frame(height: width)
            .accessibilityHidden(true)
    }
}

private struct HorizontalLine: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX, y: rect.midY))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.midY))
        return path
    }
}
