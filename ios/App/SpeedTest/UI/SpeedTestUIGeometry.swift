import Foundation

// Pure geometry and timing of the speed test's motion components (SPEC10 §1 and §3). Foundation
// only, so the Linux XCTests run it; the SwiftUI views in this folder draw what these functions
// compute. Coordinates are points, times are seconds.

// MARK: - Timing

/// The owner's motion brief in numbers. `SpeedMotion` builds the SwiftUI animations from these,
/// and the tests pin them to the brief, so a later edit cannot drift silently.
enum SpeedMotionTiming {
    /// Press: the knob shrinks to `pressScale` within 100 ms.
    static let press: TimeInterval = 0.10
    static let pressScale: CGFloat = 0.97
    /// Released below the trigger: the knob glides home on a soft spring.
    static let slideReturn: TimeInterval = 0.28
    /// Released past the trigger: the knob settles at the right end.
    static let slideSettle: TimeInterval = 0.20
    /// Arrow ↔ progress ring ↔ checkmark.
    static let glyphCrossFade: TimeInterval = 0.16
    /// 「正在测速」 surfacing in the left part of the track.
    static let statusAppear: TimeInterval = 0.20
    /// The ring fills to the end before it turns into the checkmark.
    static let ringComplete: TimeInterval = 0.20
    /// A finished or stopped test stays at the right end this long before the knob glides back.
    static let holdAfterResult: TimeInterval = 1.2
    /// A failure message stays twice as long, so it can be read.
    static let holdAfterFailure: TimeInterval = 2.4
    /// An engine that does not start within this time after the slide: the knob goes back.
    static let startTimeout: TimeInterval = 1.0
    /// A changed digit of a reading.
    static let digitCrossFade: TimeInterval = 0.12
    /// The first sample: the curve's starting point and the reading appear together.
    static let appear: TimeInterval = 0.20
    /// The newest curve segment grows from the previous sample to the new one.
    static let segmentGrowth: TimeInterval = 0.20
    /// The chart's y-domain grows.
    static let rescale: TimeInterval = 0.24
    /// The packet loss bar's green/red boundary.
    static let boundary: TimeInterval = 0.18
    /// The packet loss card's bottom edge extending or retracting.
    static let expand: TimeInterval = 0.26
    /// On collapse the details fade before the edge retracts.
    static let detailsFade: TimeInterval = 0.12
    /// Old curves and values fade out when the next test starts.
    static let resultsFadeOut: TimeInterval = 0.16
    /// A bottom metric's value clearing from `blurInRadius` to sharp.
    static let blurIn: TimeInterval = 0.24
    static let blurInRadius: CGFloat = 2
}

// MARK: - Slide to start

/// Geometry of 「滑动以启动」 (figure 3). The knob's *front* is the edge that faces the direction
/// of travel (the right edge, since the knob slides right); the brief's transition band lies in
/// front of it.
enum SlideGeometry {
    /// Width of the transition band in front of the knob.
    static let band: CGFloat = 24
    /// Blur of a glyph at the knob's front.
    static let maxBlur: CGFloat = 4
    /// Release past this fraction of the travel starts the test.
    static let triggerFraction: CGFloat = 0.85
    /// At rest the band is held back by this much, so short glyphs close to the knob (a Latin
    /// subtitle's first letter) are sharp before the finger moves. The cushion shrinks as the knob
    /// travels and is gone after this many points, so the band is the full 24 pt everywhere else.
    static let restCushion: CGFloat = 12

    /// How far the knob can move inside a track of `trackWidth`.
    static func travel(trackWidth: CGFloat, knobDiameter: CGFloat, inset: CGFloat) -> CGFloat {
        guard trackWidth.isFinite, knobDiameter.isFinite, inset.isFinite else { return 0 }
        return max(0, trackWidth - knobDiameter - 2 * inset)
    }

    /// The knob's offset for a drag `translation` from rest: it follows the finger exactly, clamped
    /// to the track.
    static func offset(translation: CGFloat, travel: CGFloat) -> CGFloat {
        guard travel > 0, translation.isFinite else { return 0 }
        return min(max(translation, 0), travel)
    }

    /// 0 at rest, 1 at the right end.
    static func progress(offset: CGFloat, travel: CGFloat) -> CGFloat {
        guard travel > 0, offset.isFinite else { return 0 }
        return min(max(offset / travel, 0), 1)
    }

    /// Whether releasing the knob at `offset` starts the test (85 % of the travel).
    static func triggers(offset: CGFloat, travel: CGFloat) -> Bool {
        travel > 0 && offset.isFinite && offset >= travel * triggerFraction - 0.0001
    }

    struct GlyphEffect: Equatable {
        var blur: CGFloat
        var opacity: Double
        static let sharp = GlyphEffect(blur: 0, opacity: 1)
        static let gone = GlyphEffect(blur: SlideGeometry.maxBlur, opacity: 0)
    }

    /// The blur and opacity of a glyph whose center is `distance` points in front of the knob's
    /// front: sharp from 24 pt out, fully blurred (4 pt) and transparent at the front, with a
    /// smoothstep in between so the band has no visible edge.
    static func glyphEffect(distance: CGFloat) -> GlyphEffect {
        guard distance.isFinite else { return .sharp }
        if distance >= band { return .sharp }
        if distance <= 0 { return .gone }
        let linear = 1 - distance / band
        let eased = linear * linear * (3 - 2 * linear)
        return GlyphEffect(blur: maxBlur * eased, opacity: Double(1 - eased))
    }

    /// The effect of a glyph centered at `glyphMidX` when the knob's front is at `knobFront` (same
    /// coordinate space) after travelling `knobOffset` from rest.
    static func glyphEffect(glyphMidX: CGFloat, knobFront: CGFloat, knobOffset: CGFloat) -> GlyphEffect {
        let cushion = max(0, restCushion - max(0, knobOffset))
        return glyphEffect(distance: glyphMidX - knobFront + cushion)
    }
}

/// What the slider shows: at rest, sliding or after the slide.
enum SlideOutcome: Equatable, Sendable {
    case finished, stopped, failed(String)
}

enum SlideStage: Equatable, Sendable {
    /// The knob at the left, the title visible (also while the finger drags it).
    case rest
    /// The knob at the right end with the progress ring; tapping it stops the test.
    case running
    /// The knob at the right end after the test, until it glides back.
    case outcome(SlideOutcome)

    /// The stage for a control that appears while the engine is in `phase`.
    static func initial(for phase: SpeedTestPhase) -> SlideStage {
        isTesting(phase) ? .running : .rest
    }

    /// The stage after the engine reports `phase`. Outcomes only follow a running test, so a
    /// control that appears after a test shows the rest state with 「滑动以重新测速」.
    func next(for phase: SpeedTestPhase) -> SlideStage {
        switch phase {
        case .relay, .latency, .download, .upload, .packetLoss:
            return .running
        case .finished:
            return self == .running ? .outcome(.finished) : self
        case .stopped:
            return self == .running ? .outcome(.stopped) : self
        case .failed(let message):
            return self == .running ? .outcome(.failed(message)) : self
        case .idle:
            return self == .running ? .rest : self
        }
    }

    /// How long the knob stays at the right end before it glides back; nil unless an outcome.
    /// A finished test first completes the ring and turns it into the checkmark.
    var holdBeforeReturn: TimeInterval? {
        switch self {
        case .rest, .running:
            return nil
        case .outcome(.finished):
            return SpeedMotionTiming.ringComplete + SpeedMotionTiming.glyphCrossFade + SpeedMotionTiming.holdAfterResult
        case .outcome(.stopped):
            return SpeedMotionTiming.holdAfterResult
        case .outcome(.failed):
            return SpeedMotionTiming.holdAfterFailure
        }
    }

    /// The label in the left part of the track while the knob is at the right end.
    var statusText: String? {
        switch self {
        case .rest: return nil
        case .running: return "正在测速"
        case .outcome(.finished): return "测速完成"
        case .outcome(.stopped): return "已停止"
        case .outcome(.failed(let message)): return message.isEmpty ? "测速失败" : message
        }
    }

    /// VoiceOver: the control is a button that starts or stops the test.
    var accessibilityLabel: String {
        self == .running ? "停止测速" : "开始测速"
    }
}

// Phase helpers live here rather than on SpeedTestPhase, so they cannot collide with what the
// engine adds to its own type.
extension SlideStage {
    /// A test is in progress.
    static func isTesting(_ phase: SpeedTestPhase) -> Bool {
        switch phase {
        case .relay, .latency, .download, .upload, .packetLoss: return true
        case .idle, .finished, .stopped, .failed: return false
        }
    }

    /// The slider's title: 「滑动以启动」 before the first test, then 「滑动以重新测速」.
    static func title(for phase: SpeedTestPhase) -> String {
        phase == .idle ? "滑动以启动" : "滑动以重新测速"
    }

    /// The polite VoiceOver announcement when the engine enters `phase`.
    static func announcement(for phase: SpeedTestPhase) -> String? {
        switch phase {
        case .idle: return nil
        case .relay: return "正在测到中继的速度"
        case .latency: return "正在测延迟"
        case .download: return "正在测下载速度"
        case .upload: return "正在测上传速度"
        case .packetLoss: return "正在测丢包"
        case .finished: return "测速完成"
        case .stopped: return "已停止测速"
        case .failed(let message): return message.isEmpty ? "测速失败" : "测速失败，\(message)"
        }
    }
}

// MARK: - Per-glyph text layout (iOS 17 fallback)

/// Where a line may break in text laid out glyph by glyph: between CJK characters, and after
/// whitespace; never inside a Latin word.
enum GlyphBreaks {
    static func opportunities(in glyphs: [Character]) -> [Bool] {
        glyphs.indices.map { index in
            guard index > 0 else { return false }
            let previous = glyphs[index - 1]
            let current = glyphs[index]
            return previous.isWhitespace || isWide(current) || isWide(previous)
        }
    }

    /// CJK ideographs, kana, Hangul, CJK punctuation and full-width forms.
    static func isWide(_ character: Character) -> Bool {
        guard let scalar = character.unicodeScalars.first?.value else { return false }
        switch scalar {
        case 0x1100...0x115F, 0x2E80...0x303F, 0x3040...0x9FFF, 0xAC00...0xD7A3, 0xF900...0xFAFF,
             0xFE30...0xFE4F, 0xFF00...0xFF60, 0xFFE0...0xFFE6, 0x20000...0x3FFFD:
            return true
        default:
            return false
        }
    }
}

/// Lays out glyphs left to right in rows, moving whole words (runs between break opportunities)
/// to the next row; a word wider than a row breaks between glyphs.
enum GlyphFlowArrangement {
    static func arrange(sizes: [CGSize], breaks: [Bool], width: CGFloat?) -> (frames: [CGRect], size: CGSize) {
        let limit = (width ?? .infinity) + 0.5
        var frames = Array(repeating: CGRect.zero, count: sizes.count)
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var widest: CGFloat = 0
        var start = 0
        while start < sizes.count {
            var end = start + 1
            while end < sizes.count, !(end < breaks.count && breaks[end]) { end += 1 }
            let wordWidth = sizes[start..<end].reduce(0) { $0 + $1.width }
            if x > 0, x + wordWidth > limit {
                y += rowHeight
                x = 0
                rowHeight = 0
            }
            for index in start..<end {
                let size = sizes[index]
                if x > 0, x + size.width > limit {
                    y += rowHeight
                    x = 0
                    rowHeight = 0
                }
                frames[index] = CGRect(x: x, y: y, width: size.width, height: size.height)
                x += size.width
                rowHeight = max(rowHeight, size.height)
                widest = max(widest, x)
            }
            start = end
        }
        return (frames, CGSize(width: widest, height: sizes.isEmpty ? 0 : y + rowHeight))
    }
}

// MARK: - Live curve

/// One cubic Bézier segment.
struct CubicSegment: Equatable {
    var p0: CGPoint
    var c1: CGPoint
    var c2: CGPoint
    var p1: CGPoint

    func point(at t: CGFloat) -> CGPoint {
        let u = 1 - t
        let a = u * u * u, b = 3 * u * u * t, c = 3 * u * t * t, d = t * t * t
        return CGPoint(x: a * p0.x + b * c1.x + c * c2.x + d * p1.x,
                       y: a * p0.y + b * c1.y + c * c2.y + d * p1.y)
    }

    /// de Casteljau: the parts before and after `t`.
    func split(at t: CGFloat) -> (CubicSegment, CubicSegment) {
        let t = min(max(t, 0), 1)
        func lerp(_ a: CGPoint, _ b: CGPoint) -> CGPoint {
            CGPoint(x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t)
        }
        let q0 = lerp(p0, c1), q1 = lerp(c1, c2), q2 = lerp(c2, p1)
        let r0 = lerp(q0, q1), r1 = lerp(q1, q2)
        let s = lerp(r0, r1)
        return (CubicSegment(p0: p0, c1: q0, c2: r0, p1: s), CubicSegment(p0: s, c1: r1, c2: q2, p1: p1))
    }

    /// The parameter where the segment reaches `x`. The control points sit at a third and two
    /// thirds of the span, so x grows monotonically with t and bisection converges.
    func parameter(atX x: CGFloat) -> CGFloat {
        if x <= p0.x { return 0 }
        if x >= p1.x { return 1 }
        var low: CGFloat = 0
        var high: CGFloat = 1
        for _ in 0..<32 {
            let mid = (low + high) / 2
            if point(at: mid).x < x { low = mid } else { high = mid }
        }
        return (low + high) / 2
    }
}

/// A monotone cubic curve through the samples that never overshoots them (Fritsch–Carlson
/// limits) and is *prefix stable*: a segment depends only on the samples up to its own end, so
/// appending a sample extends the curve from its end and never moves what is already drawn. The
/// price is a corner where the speed turns (a peak or a valley), as in the reference chart.
enum MonotoneCurve {
    /// Drops points that are not finite or do not move strictly to the right.
    static func sanitized(_ points: [CGPoint]) -> [CGPoint] {
        var result: [CGPoint] = []
        result.reserveCapacity(points.count)
        for point in points where point.x.isFinite && point.y.isFinite {
            if let last = result.last, point.x <= last.x { continue }
            result.append(point)
        }
        return result
    }

    /// Segments between consecutive `points` (x strictly increasing; see `sanitized`).
    static func segments(through points: [CGPoint]) -> [CubicSegment] {
        guard points.count > 1 else { return [] }
        var segments: [CubicSegment] = []
        segments.reserveCapacity(points.count - 1)
        // The tangent the previous segment ended with; nil before the first segment.
        var incoming: CGFloat? = nil
        for index in 0..<(points.count - 1) {
            let a = points[index], b = points[index + 1]
            let h = b.x - a.x
            let secant = (b.y - a.y) / h
            var start: CGFloat = 0
            var end: CGFloat = 0
            if secant != 0, secant.isFinite {
                if let previous = incoming {
                    // Continue the incoming slope where it runs the same way, at most 3× the secant
                    // (beyond that the segment would overshoot); a turn starts flat.
                    start = (previous != 0 && (previous > 0) == (secant > 0))
                        ? (secant > 0 ? 1 : -1) * min(abs(previous), 3 * abs(secant))
                        : 0
                } else {
                    start = secant
                }
                end = secant
                // Fritsch–Carlson: keep (α, β) inside the circle of radius 3.
                let alpha = start / secant, beta = end / secant
                let sum = alpha * alpha + beta * beta
                if sum > 9 {
                    let tau = 3 / sum.squareRoot()
                    start = tau * alpha * secant
                    end = tau * beta * secant
                }
            }
            segments.append(CubicSegment(p0: a,
                                         c1: CGPoint(x: a.x + h / 3, y: a.y + start * h / 3),
                                         c2: CGPoint(x: b.x - h / 3, y: b.y - end * h / 3),
                                         p1: b))
            incoming = end
        }
        return segments
    }
}

/// What part of a curve to draw while its newest segment grows. `visible` runs from n−1 to n when
/// the n-th sample arrives: the whole part is drawn, the fractional part is how far the newest
/// segment has grown (revealed left to right, by x).
struct CurveReveal: Equatable {
    enum Mode: Equatable { case grow, settled, newest }

    var segments: [CubicSegment] = []
    /// Samples the curve has reached (a dot each).
    var dots: [CGPoint] = []
    /// The first sample's dot while it appears (scale 0…1); nil otherwise.
    var appearingDotScale: CGFloat? = nil
    /// The growing end, where a dot travels with the curve; nil when the newest sample is reached.
    var tip: CGPoint? = nil

    /// - `grow`: complete segments plus the left part of the growing one.
    /// - `settled`: only what is complete (Reduce Motion draws the newest part separately).
    /// - `newest`: only the newest, still incomplete segment and its sample's dot, whole (Reduce
    ///   Motion fades it in by `visible`'s fraction).
    init(points: [CGPoint], segments all: [CubicSegment], visible: CGFloat, mode: Mode) {
        let count = points.count
        guard count > 0, visible.isFinite else { return }
        let clamped = min(max(visible, 0), CGFloat(count))
        let whole = Int(clamped.rounded(.down))
        let fraction = clamped - CGFloat(whole)
        switch mode {
        case .grow, .settled:
            dots = Array(points.prefix(whole))
            if whole >= 2 { segments = Array(all.prefix(min(whole - 1, all.count))) }
            guard mode == .grow, fraction > 0 else { return }
            if whole == 0 {
                appearingDotScale = fraction
            } else if whole - 1 < all.count {
                let growing = all[whole - 1]
                let x = growing.p0.x + fraction * (growing.p1.x - growing.p0.x)
                let part = growing.split(at: growing.parameter(atX: x)).0
                segments.append(part)
                tip = part.p1
            }
        case .newest:
            guard fraction > 0, whole < count else { return }
            dots = [points[whole]]
            if whole >= 1, whole - 1 < all.count { segments = [all[whole - 1]] }
        }
    }
}

/// The chart's y-domain: a "nice" ceiling on a fine ladder of 1.1 × the largest sample. Figure 1's
/// curve reaches the top of its plot, so the headroom is 1.1 rather than SPEC10's 1.25 (VISUAL11
/// C18); the domain still only grows.
enum ChartScale {
    static let headroom: Double = 1.1
    static let ladder: [Double] = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]
    /// The domain before any sample (or when every sample is 0).
    static let emptyDomain: Double = 1

    /// The smallest ladder value × 10ᵏ that is at least `value`.
    static func niceCeiling(_ value: Double) -> Double {
        guard value.isFinite, value > 0 else { return emptyDomain }
        let exponent = (log10(value)).rounded(.down)
        let base = pow(10, exponent)
        for step in ladder where step * base >= value * (1 - 1e-9) {
            return step * base
        }
        return 10 * base
    }

    /// The y-domain for samples whose largest value is `maximum`. Within one test the samples
    /// only grow in number, so the largest value, and with it the domain, only grows.
    static func domain(forMaximum maximum: Double) -> Double {
        guard maximum.isFinite, maximum > 0 else { return emptyDomain }
        return niceCeiling(maximum * headroom)
    }
}

/// Maps (seconds, Mbps) into a chart rectangle: a fixed x-domain of the phase's planned duration,
/// y from 0 at the bottom to `yMax` at the top; values outside are clamped to the edges.
struct ChartMapping: Equatable {
    /// The plot's inset inside the chart, so dots and the line's round caps are not clipped.
    static let plotInset: CGFloat = 3

    var rect: CGRect
    var duration: Double
    var yMax: Double

    func x(_ time: Double) -> CGFloat {
        guard duration > 0, time.isFinite else { return rect.minX }
        return rect.minX + rect.width * CGFloat(min(max(time / duration, 0), 1))
    }

    func y(_ value: Double) -> CGFloat {
        guard yMax > 0, value.isFinite else { return rect.maxY }
        return rect.maxY - rect.height * CGFloat(min(max(value / yMax, 0), 1))
    }

    func point(_ data: CGPoint) -> CGPoint {
        CGPoint(x: x(Double(data.x)), y: y(Double(data.y)))
    }
}

// MARK: - Readings

/// One character position of a reading.
struct DigitCell: Equatable, Identifiable {
    /// Stable per position: −k for the k-th integer slot left of the decimal point, 0 for the
    /// point, +k for the k-th fraction slot. A cell keeps its id while its character changes, so
    /// only changed characters cross-fade.
    var id: Int
    /// nil: an empty slot that keeps its width.
    var character: Character?
    var isPoint: Bool
}

/// A fixed character layout around the decimal point. While a reading is live the layout only
/// grows (the union of every value shown), so the decimal point and the unit stay where they
/// are when the speed swings from 19.6 to 8.42 to 21.3.
struct DigitSlotLayout: Equatable {
    var integerSlots: Int
    /// 0: no decimal point slot.
    var fractionSlots: Int

    init(integerSlots: Int, fractionSlots: Int) {
        self.integerSlots = max(0, integerSlots)
        self.fractionSlots = max(0, fractionSlots)
    }

    /// The exact layout of `text`.
    init(text: String) {
        let parts = Self.parts(of: text)
        self.init(integerSlots: parts.integer.count, fractionSlots: parts.fraction?.count ?? 0)
    }

    func union(_ other: DigitSlotLayout) -> DigitSlotLayout {
        DigitSlotLayout(integerSlots: max(integerSlots, other.integerSlots),
                        fractionSlots: max(fractionSlots, other.fractionSlots))
    }

    /// The cells for `text` in this layout: integer characters right-aligned to the point,
    /// fraction characters left-aligned after it, empty slots elsewhere.
    func cells(for text: String) -> [DigitCell] {
        let own = DigitSlotLayout(text: text)
        let layout = union(own)
        let parts = Self.parts(of: text)
        var cells: [DigitCell] = []
        cells.reserveCapacity(layout.integerSlots + layout.fractionSlots + 1)
        let integer = Array(parts.integer)
        for slot in stride(from: layout.integerSlots, through: 1, by: -1) {
            let index = integer.count - slot
            cells.append(DigitCell(id: -slot, character: index >= 0 ? integer[index] : nil, isPoint: false))
        }
        if layout.fractionSlots > 0 {
            cells.append(DigitCell(id: 0, character: parts.fraction == nil ? nil : ".", isPoint: true))
            let fraction = Array(parts.fraction ?? "")
            for slot in 1...layout.fractionSlots {
                cells.append(DigitCell(id: slot, character: slot <= fraction.count ? fraction[slot - 1] : nil, isPoint: false))
            }
        }
        return cells
    }

    private static func parts(of text: String) -> (integer: Substring, fraction: Substring?) {
        guard let point = text.firstIndex(of: ".") else { return (text[...], nil) }
        return (text[..<point], text[text.index(after: point)...])
    }
}

// MARK: - Packet loss bar

enum LossBarGeometry {
    /// A narrow light seam between green and red.
    static let seam: CGFloat = 1
    /// A share above 0 is never thinner than this, so one lost packet in a thousand still shows.
    static let minimumPart: CGFloat = 3

    /// Received share of the measured packets; nil until a packet is measured.
    static func receivedFraction(received: Int, lost: Int) -> Double? {
        let measured = received + lost
        guard measured > 0, received >= 0, lost >= 0 else { return nil }
        return Double(received) / Double(measured)
    }

    /// Widths of the green (leading) and red (trailing) parts for a received `fraction`.
    static func widths(fraction: Double, width: CGFloat) -> (received: CGFloat, lost: CGFloat) {
        guard width > 0, fraction.isFinite else { return (0, 0) }
        if fraction >= 1 { return (width, 0) }
        if fraction <= 0 { return (0, width) }
        let available = max(0, width - seam)
        guard available > 2 * minimumPart else {
            let received = available * CGFloat(fraction)
            return (received, available - received)
        }
        let received = min(max(available * CGFloat(fraction), minimumPart), available - minimumPart)
        return (received, available - received)
    }

    /// A share as a percentage number without the sign: whole percent, except that a share
    /// strictly between 0 and 1 % or between 99 and 100 % keeps one decimal and is rounded away
    /// from the ends, so a single lost packet never reads as 「已接收 100%」 or 「丢包 0」.
    static func percentNumber(_ fraction: Double) -> String {
        guard fraction.isFinite else { return "–" }
        let percent = fraction * 100
        if percent <= 0 { return "0" }
        if percent >= 100 { return "100" }
        if percent < 1 {
            let tenths = Int((percent * 10 - 1e-9).rounded(.up))
            return tenths >= 10 ? "1" : "0.\(tenths)"
        }
        if percent > 99 {
            let tenths = Int((percent * 10 + 1e-9).rounded(.down))
            return tenths <= 990 ? "99" : "99.\(tenths - 990)"
        }
        return String(Int(percent.rounded()))
    }
}

// MARK: - Expanding details

/// The packet loss card's details grow from its top: `progress` × their height is visible, and
/// the band just above the moving edge is blurred, more at the start, sharp when fully open.
enum RevealGeometry {
    static let band: CGFloat = 24
    static let maxBlur: CGFloat = 3

    static func edgeBlur(progress: CGFloat) -> CGFloat {
        guard progress.isFinite else { return 0 }
        return maxBlur * (1 - min(max(progress, 0), 1))
    }

    /// Unit gradient locations (top 0, bottom 1, over the details' full height) where the sharp
    /// copy starts to fade and where the visible edge is.
    static func bandStops(progress: CGFloat, height: CGFloat) -> (fadeStart: CGFloat, edge: CGFloat) {
        let edge = progress.isFinite ? min(max(progress, 0), 1) : 1
        guard height > 0 else { return (edge, edge) }
        return (max(0, edge - band / height), edge)
    }
}

// MARK: - Text

/// Formatting the components need for their own text. The readings themselves come from the
/// engine's formatter; these defaults follow the same rules (SPEC10 §2 `SpeedFormat`).
enum SpeedTestUIFormat {
    /// 1000 → "1,000" (the grouping the figures use, whatever the locale).
    static func grouped(_ value: Int) -> String {
        let digits = String(value.magnitude)
        var result = ""
        for (index, character) in digits.enumerated() {
            if index > 0, (digits.count - index) % 3 == 0 { result.append(",") }
            result.append(character)
        }
        return value < 0 ? "-" + result : result
    }

    /// 「(n/1,000)」 after 「丢包测试」.
    static func countCaption(measured: Int, total: Int) -> String {
        "(\(grouped(max(0, measured)))/\(grouped(max(0, total))))"
    }

    /// Data used, in decimal megabytes: "0 MB", "0.4 MB", "5.2 MB", "123 MB", "1.2 GB".
    static func megabytes(_ bytes: Int64) -> String {
        guard bytes > 0 else { return "0 MB" }
        let megabytes = Double(bytes) / 1_000_000
        if megabytes >= 1000 {
            return "\(oneDecimal(megabytes / 1000)) GB"
        }
        if megabytes >= 100 { return "\(Int(megabytes.rounded())) MB" }
        return "\(oneDecimal(max(megabytes, 0.1))) MB"
    }

    /// Mbps with three significant digits: "19.6", "5.38", "123"; "0" for 0.
    static func mbps(_ value: Double) -> String {
        guard value.isFinite, value > 0 else { return "0" }
        if value >= 100 { return String(Int(value.rounded())) }
        if value >= 10 {
            let rounded = (value * 10).rounded() / 10
            return rounded >= 100 ? "100" : fixed(rounded, digits: 1)
        }
        let rounded = (value * 100).rounded() / 100
        return rounded >= 10 ? "10.0" : fixed(rounded, digits: 2)
    }

    /// Milliseconds: whole above 100 ("117"), one decimal below ("24.6", "5.5").
    static func milliseconds(_ value: Double) -> String {
        guard value.isFinite, value > 0 else { return "0" }
        if value >= 99.95 { return String(Int(value.rounded())) }
        return fixed((value * 10).rounded() / 10, digits: 1)
    }

    private static func oneDecimal(_ value: Double) -> String {
        let tenths = Int((value * 10).rounded())
        return tenths % 10 == 0 ? "\(tenths / 10)" : "\(tenths / 10).\(tenths % 10)"
    }

    private static func fixed(_ value: Double, digits: Int) -> String {
        let scale = digits == 1 ? 10 : 100
        let scaled = Int((value * Double(scale)).rounded())
        let fraction = String(scaled % scale)
        let padded = String(repeating: "0", count: max(0, digits - fraction.count)) + fraction
        return "\(scaled / scale).\(padded)"
    }
}

// MARK: - Explanations

/// The ⓘ explanations (SPEC10 §1, "ⓘ buttons").
enum SpeedInfoTopic: Equatable {
    case download, upload, latency, jitter
    /// `target` is the packet loss target the engine reports (normally 1.1.1.1:53).
    case packetLoss(target: String)
    /// The phone → relay segment (SPEC11 §5).
    case relay

    var title: String {
        switch self {
        case .download: return "下载"
        case .upload: return "上传"
        case .latency: return "延迟"
        case .jitter: return "抖动"
        case .packetLoss: return "丢包"
        case .relay: return "到中继"
        }
    }

    var body: String {
        switch self {
        case .download:
            return "从 Cloudflare 测速服务器（speed.cloudflare.com）下载测试数据约 10 秒，每 0.5 秒记录一次速度。"
                + "大号数字是这些样本的第 90 百分位：九成样本不高于它。最终结果不计开头 1 秒的慢启动。"
                + "已连接时测速经过隧道，未连接时直连。"
        case .upload:
            return "向 Cloudflare 测速服务器上传随机数据约 10 秒，每 0.5 秒记录一次速度。"
                + "大号数字是这些样本的第 90 百分位：九成样本不高于它。最终结果不计开头 1 秒的慢启动。"
        case .latency:
            return "空闲时一次往返所需的时间，取多次测量的中位数。"
                + "↓ 和 ↑ 是下载、上传进行时测得的往返时间；网络忙时延迟通常会升高。"
        case .jitter:
            return "相邻两次往返时间之差的平均值，越小越稳定。"
                + "↓ 和 ↑ 是下载、上传进行时的抖动。"
        case .packetLoss(let target):
            return "向 \(target) 发送 1,000 个小 UDP 包（DNS 查询），每秒 100 个；"
                + "3 秒内没有收到回应的包记为丢失。丢包率是丢失数占已测包数的比例。"
        case .relay:
            return RelaySegmentText.explanation
        }
    }
}
