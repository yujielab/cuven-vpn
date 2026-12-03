import SwiftUI

// StatusGlyph (DESIGN-UI §3.6, BRIEF-UI addendum 3): one family of thin, round-capped,
// monochrome glyphs that draw themselves with trim animations, used wherever a state is shown.
// Geometry and timings follow the reference video: precise, quiet, ease-out, short fades between
// states, no color flashes and no spinning.

/// The states the glyph family can show.
enum GlyphState: Hashable {
    /// 未连接: dashed ring.
    case idle
    /// 正在连接: enter glyph (solid arc, arrow, trailing dashes).
    case connecting
    /// 重新连接中 / 应用设置中 / 读取: ring plus pie sector (nil = a calm half).
    case progress(Double?)
    /// 已连接 / 已生效: ring plus check.
    case done
    /// 始终开启已暂停: dashed ring plus minus.
    case paused
    /// 连接失败: dashed ring plus X.
    case failed
    /// 断网保护拦截中: ring plus slash.
    case blocked

    /// The shape family, without the progress fraction. A change of kind redraws the glyph; a
    /// change of fraction only moves the sector.
    enum Kind: Hashable {
        case idle, connecting, progress, done, paused, failed, blocked
    }

    var kind: Kind {
        switch self {
        case .idle: .idle
        case .connecting: .connecting
        case .progress: .progress
        case .done: .done
        case .paused: .paused
        case .failed: .failed
        case .blocked: .blocked
        }
    }

    /// The sector fraction for `.progress` (clamped to 0...1; nil draws half).
    var fraction: Double {
        if case .progress(let value) = self {
            return min(max(value ?? 0.5, 0), 1)
        }
        return 0.5
    }
}

/// A self-drawing status glyph. Decorative: VoiceOver never describes the shape, so put the state
/// text next to it.
struct StatusGlyph: View {
    let state: GlyphState
    let size: CGFloat
    let tint: Color
    let doneTint: Color?
    let drawDelay: Double

    @Environment(\.accessibilityReduceMotion) var reduceMotion

    /// - Parameters:
    ///   - size: the square frame; the stroke width scales with it (1.5–5 pt).
    ///   - tint: the neutral stroke color.
    ///   - doneTint: `.done` cross-fades to this color after the check has drawn.
    ///   - drawDelay: extra delay before drawing, for staggered grids (`index * 0.05`).
    init(_ state: GlyphState, size: CGFloat = 24, tint: Color = CuvenColor.textSecondary,
         doneTint: Color? = nil, drawDelay: Double = 0) {
        self.state = state
        self.size = size
        self.tint = tint
        self.doneTint = doneTint
        self.drawDelay = drawDelay
    }

    var body: some View {
        ZStack {
            GlyphDrawing(kind: state.kind,
                         fraction: state.fraction,
                         size: size,
                         tint: tint,
                         doneTint: doneTint,
                         startDelay: drawDelay + GlyphTiming.incomingDelay,
                         reduceMotion: reduceMotion)
                .id(state.kind)
                .transition(reduceMotion
                            ? AnyTransition.opacity
                            : AnyTransition.asymmetric(insertion: .identity, removal: .opacity))
        }
        .frame(width: size, height: size)
        .animation(reduceMotion ? Motion.reduced : GlyphTiming.outgoing, value: state.kind)
        .accessibilityHidden(true)
    }
}

/// Timings from the reference video (DESIGN-UI §3.6 choreography).
enum GlyphTiming {
    /// The outgoing glyph fades out.
    static let outgoing = Animation.easeOut(duration: 0.18)
    /// The incoming glyph starts drawing after this delay.
    static let incomingDelay = 0.15
    /// Stagger between glyphs in a grid.
    static let stagger = 0.05
}

/// Stroke width and radius for a glyph of a given size.
struct GlyphGeometry {
    let size: CGFloat

    var lineWidth: CGFloat { min(max(1.5, size * 0.085), 5) }
    /// Radius of the ring's stroke center line.
    var radius: CGFloat { size / 2 - lineWidth / 2 }
}

// MARK: - Drawing

private struct GlyphDrawing: View {
    let kind: GlyphState.Kind
    let fraction: Double
    let size: CGFloat
    let tint: Color
    let doneTint: Color?
    let startDelay: Double
    let reduceMotion: Bool

    // Part values persist in @State, so a re-render with the same kind never restarts drawing.
    @State private var ringT: CGFloat
    @State private var dashT: CGFloat
    @State private var arcT: CGFloat
    @State private var arrowT: CGFloat
    @State private var headT: CGFloat
    @State private var enterDashT: CGFloat
    @State private var sectorT: Double
    @State private var dotS: CGFloat
    @State private var checkT: CGFloat
    @State private var minusT: CGFloat
    @State private var xAngle: Double
    @State private var slashT: CGFloat
    @State private var settle: CGFloat = 1
    @State private var tintMix: Double
    @State private var started = false

    init(kind: GlyphState.Kind, fraction: Double, size: CGFloat, tint: Color, doneTint: Color?,
         startDelay: Double, reduceMotion: Bool) {
        self.kind = kind
        self.fraction = fraction
        self.size = size
        self.tint = tint
        self.doneTint = doneTint
        self.startDelay = startDelay
        self.reduceMotion = reduceMotion
        // Reduce Motion: every part starts at its final value.
        let end: CGFloat = reduceMotion ? 1 : 0
        _ringT = State(initialValue: end)
        _dashT = State(initialValue: end)
        _arcT = State(initialValue: end)
        _arrowT = State(initialValue: end)
        _headT = State(initialValue: end)
        _enterDashT = State(initialValue: end)
        _sectorT = State(initialValue: reduceMotion ? 1 : 0)
        _dotS = State(initialValue: end)
        _checkT = State(initialValue: end)
        _minusT = State(initialValue: end)
        _xAngle = State(initialValue: reduceMotion ? 45 : 0)
        _slashT = State(initialValue: end)
        _tintMix = State(initialValue: reduceMotion ? 1 : 0)
    }

    var body: some View {
        ZStack {
            parts(tint)
            if kind == .done, let doneTint {
                parts(doneTint).opacity(tintMix)
            }
        }
        .frame(width: size, height: size)
        .scaleEffect(settle)
        .onAppear(perform: draw)
    }

    // MARK: Parts

    @ViewBuilder
    private func parts(_ color: Color) -> some View {
        let geometry = GlyphGeometry(size: size)
        let lw = geometry.lineWidth
        let r = geometry.radius
        let solid = StrokeStyle(lineWidth: lw, lineCap: .round, lineJoin: .round)
        ZStack {
            switch kind {
            case .idle:
                dashedRing(color, lw: lw, r: r)
            case .connecting:
                // Solid arc from 12 o'clock counter-clockwise over the left side (195°), drawn
                // from the 12 o'clock end.
                Circle()
                    .inset(by: lw / 2)
                    .trim(from: 1 - GlyphShapes.enterArcSweep * arcT, to: 1)
                    .stroke(color, style: solid)
                    .rotationEffect(.degrees(-90))
                GlyphLine(from: GlyphShapes.arrowTail, to: GlyphShapes.arrowTip, lineWidth: lw)
                    .trim(from: 0, to: arrowT)
                    .stroke(color, style: solid)
                GlyphLine(from: GlyphShapes.arrowTip, to: GlyphShapes.arrowBarbUp, lineWidth: lw)
                    .trim(from: 0, to: headT)
                    .stroke(color, style: solid)
                GlyphLine(from: GlyphShapes.arrowTip, to: GlyphShapes.arrowBarbDown, lineWidth: lw)
                    .trim(from: 0, to: headT)
                    .stroke(color, style: solid)
                EnterDashes(progress: enterDashT, lineWidth: lw)
                    .stroke(color, style: solid)
            case .progress:
                Circle()
                    .inset(by: lw / 2)
                    .trim(from: 0, to: ringT)
                    .stroke(color, style: solid)
                    .rotationEffect(.degrees(-90))
                SectorShape(end: fraction * sectorT, inset: lw / 2 + 2 * lw)
                    .fill(color)
                    .animation(reduceMotion ? nil : .smooth(duration: 0.35), value: fraction)
            case .done:
                Circle()
                    .inset(by: lw / 2)
                    .trim(from: 0, to: ringT)
                    .stroke(color, style: solid)
                    .rotationEffect(.degrees(-90))
                Circle()
                    .fill(color)
                    .frame(width: lw, height: lw)
                    .scaleEffect(dotS)
                    .offset(x: GlyphShapes.checkStart.x * r, y: GlyphShapes.checkStart.y * r)
                GlyphPolyline(points: GlyphShapes.check, lineWidth: lw)
                    .trim(from: 0, to: checkT)
                    .stroke(color, style: solid)
            case .paused:
                dashedRing(color, lw: lw, r: r)
                minus(color, style: solid, lw: lw)
            case .failed:
                dashedRing(color, lw: lw, r: r)
                minus(color, style: solid, lw: lw)
                    .rotationEffect(.degrees(xAngle))
                minus(color, style: solid, lw: lw)
                    .rotationEffect(.degrees(-xAngle))
            case .blocked:
                Circle()
                    .inset(by: lw / 2)
                    .trim(from: 0, to: ringT)
                    .stroke(color, style: solid)
                    .rotationEffect(.degrees(-90))
                GlyphLine(from: GlyphShapes.slashStart, to: GlyphShapes.slashEnd, lineWidth: lw)
                    .trim(from: 0, to: slashT)
                    .stroke(color, style: solid)
            }
        }
    }

    /// Ten rounded dashes, the first centered on 12 o'clock, appearing one after another
    /// clockwise as `dashT` grows.
    private func dashedRing(_ color: Color, lw: CGFloat, r: CGFloat) -> some View {
        let segment = 2 * .pi * r / 10
        let on = max(0.001, segment * 0.5 - lw)
        let off = segment - on
        return Circle()
            .inset(by: lw / 2)
            .trim(from: 0, to: dashT)
            .stroke(color, style: StrokeStyle(lineWidth: lw, lineCap: .round, lineJoin: .round,
                                              dash: [on, off], dashPhase: on / 2))
            .rotationEffect(.degrees(-90))
    }

    /// A horizontal stroke of ±0.3 r that grows from the center.
    private func minus(_ color: Color, style: StrokeStyle, lw: CGFloat) -> some View {
        GlyphLine(from: CGPoint(x: -0.3, y: 0), to: CGPoint(x: 0.3, y: 0), lineWidth: lw)
            .trim(from: 0.5 - minusT / 2, to: 0.5 + minusT / 2)
            .stroke(color, style: style)
    }

    // MARK: Choreography

    private func draw() {
        guard !started else { return }
        started = true
        guard !reduceMotion else { return }
        let d = startDelay
        switch kind {
        case .idle:
            withAnimation(.easeOut(duration: 0.55).delay(d)) { dashT = 1 }
        case .connecting:
            withAnimation(.easeOut(duration: 0.35).delay(d)) { arcT = 1 }
            withAnimation(.easeOut(duration: 0.25).delay(d + 0.05)) { arrowT = 1 }
            withAnimation(.easeOut(duration: 0.15).delay(d + 0.25)) { headT = 1 }
            withAnimation(.easeOut(duration: 0.3).delay(d + 0.3)) { enterDashT = 1 }
        case .progress:
            withAnimation(.easeOut(duration: 0.5).delay(d)) {
                ringT = 1
                sectorT = 1
            }
        case .done:
            withAnimation(.easeOut(duration: 0.4).delay(d)) { ringT = 1 }
            withAnimation(.easeOut(duration: 0.1).delay(d + 0.4)) { dotS = 1 }
            withAnimation(.easeOut(duration: 0.3).delay(d + 0.5)) { checkT = 1 }
            // A very subtle settle (2 %), no bounce.
            withAnimation(.easeOut(duration: 0.12).delay(d + 0.68), completionCriteria: .logicallyComplete) {
                settle = 1.02
            } completion: {
                withAnimation(.snappy(duration: 0.18, extraBounce: 0)) { settle = 1 }
            }
            if doneTint != nil {
                withAnimation(.easeInOut(duration: 0.25).delay(d + 0.8)) { tintMix = 1 }
            }
        case .paused:
            withAnimation(.easeOut(duration: 0.55).delay(d)) { dashT = 1 }
            withAnimation(.easeOut(duration: 0.2).delay(d + 0.5)) { minusT = 1 }
        case .failed:
            withAnimation(.easeOut(duration: 0.55).delay(d)) { dashT = 1 }
            withAnimation(.easeOut(duration: 0.2).delay(d + 0.5)) { minusT = 1 }
            withAnimation(.snappy(duration: 0.25, extraBounce: 0).delay(d + 0.75)) { xAngle = 45 }
        case .blocked:
            withAnimation(.easeOut(duration: 0.35).delay(d)) { ringT = 1 }
            withAnimation(.easeOut(duration: 0.25).delay(d + 0.35)) { slashT = 1 }
        }
    }
}

// MARK: - Shapes

/// Glyph geometry in units of the ring radius, relative to the center; y grows downward.
/// Angles run clockwise from 12 o'clock.
enum GlyphShapes {
    /// The enter arc covers 195° counter-clockwise from 12 o'clock.
    static let enterArcSweep: CGFloat = 195.0 / 360.0
    /// The arrow sits slightly right of center to balance the head's weight.
    static let arrowTail = CGPoint(x: -0.35, y: 0)
    static let arrowTip = CGPoint(x: 0.45, y: 0)
    /// Head: two strokes of 0.32 r at ±40° (cos 40° = 0.766, sin 40° = 0.643).
    static let arrowBarbUp = CGPoint(x: 0.45 - 0.32 * 0.766, y: -0.32 * 0.643)
    static let arrowBarbDown = CGPoint(x: 0.45 - 0.32 * 0.766, y: 0.32 * 0.643)
    /// Short stroke down-right, long stroke up-right; optically centered.
    static let checkStart = CGPoint(x: -0.28, y: 0)
    static let check: [CGPoint] = [checkStart, CGPoint(x: -0.06, y: 0.22), CGPoint(x: 0.32, y: -0.22)]
    /// From the lower left (225°) to the upper right (45°) at 0.62 r.
    static let slashStart = polar(225, 0.62)
    static let slashEnd = polar(45, 0.62)
    /// Centers of the enter glyph's four trailing dashes, evenly spaced in the open right side.
    static let enterDashCenters: [Double] = [33, 66, 99, 132]

    /// A point at `degrees` clockwise from 12 o'clock and `distance` radii from the center.
    static func polar(_ degrees: Double, _ distance: Double) -> CGPoint {
        let a = degrees * .pi / 180
        return CGPoint(x: distance * sin(a), y: -distance * cos(a))
    }
}

/// A straight stroke between two points given in radius units.
private struct GlyphLine: Shape {
    var from: CGPoint
    var to: CGPoint
    var lineWidth: CGFloat

    func path(in rect: CGRect) -> Path {
        let c = CGPoint(x: rect.midX, y: rect.midY)
        let r = min(rect.width, rect.height) / 2 - lineWidth / 2
        var path = Path()
        path.move(to: CGPoint(x: c.x + from.x * r, y: c.y + from.y * r))
        path.addLine(to: CGPoint(x: c.x + to.x * r, y: c.y + to.y * r))
        return path
    }
}

/// An open polyline through points given in radius units.
private struct GlyphPolyline: Shape {
    var points: [CGPoint]
    var lineWidth: CGFloat

    func path(in rect: CGRect) -> Path {
        let c = CGPoint(x: rect.midX, y: rect.midY)
        let r = min(rect.width, rect.height) / 2 - lineWidth / 2
        var path = Path()
        for (index, point) in points.enumerated() {
            let p = CGPoint(x: c.x + point.x * r, y: c.y + point.y * r)
            if index == 0 { path.move(to: p) } else { path.addLine(to: p) }
        }
        return path
    }
}

/// A clockwise arc on the ring between two angles (degrees from 12 o'clock), as a fine polyline
/// so the direction never depends on the coordinate system.
private func ringArc(_ path: inout Path, center c: CGPoint, radius r: CGFloat, from a: Double, to b: Double) {
    guard b > a else { return }
    let steps = max(2, Int((b - a) / 3))
    for i in 0...steps {
        let angle = (a + (b - a) * Double(i) / Double(steps)) * .pi / 180
        let p = CGPoint(x: c.x + r * sin(angle), y: c.y - r * cos(angle))
        if i == 0 { path.move(to: p) } else { path.addLine(to: p) }
    }
}

/// The enter glyph's four trailing dashes; they appear one after another (`progress` is the
/// animatable 0...1 value, so the order survives interpolation).
private struct EnterDashes: Shape {
    var progress: CGFloat
    var lineWidth: CGFloat

    var animatableData: CGFloat {
        get { progress }
        set { progress = newValue }
    }

    func path(in rect: CGRect) -> Path {
        let c = CGPoint(x: rect.midX, y: rect.midY)
        let r = min(rect.width, rect.height) / 2 - lineWidth / 2
        guard r > 0 else { return Path() }
        // Visual dash length matches the dashed ring: half a tenth of the circumference,
        // including the round caps.
        let capDegrees = Double(lineWidth / 2 / r) * 180 / .pi
        let half = max(0.05, 9 - capDegrees)
        let count = GlyphShapes.enterDashCenters.count
        var path = Path()
        for (index, center) in GlyphShapes.enterDashCenters.enumerated() {
            let local = min(max(Double(progress) * Double(count) - Double(index), 0), 1)
            guard local > 0 else { continue }
            let start = center - half
            ringArc(&path, center: c, radius: r, from: start, to: start + 2 * half * local)
        }
        return path
    }
}

/// A filled pie sector from 12 o'clock clockwise to `end` (0...1 of a turn), inset from the ring.
private struct SectorShape: Shape {
    var end: Double
    var inset: CGFloat

    var animatableData: Double {
        get { end }
        set { end = newValue }
    }

    func path(in rect: CGRect) -> Path {
        let c = CGPoint(x: rect.midX, y: rect.midY)
        let r = min(rect.width, rect.height) / 2 - inset
        let sweep = min(max(end, 0), 1) * 360
        guard r > 0, sweep > 0.5 else { return Path() }
        var path = Path()
        path.move(to: c)
        let steps = max(2, Int(sweep / 3))
        for i in 0...steps {
            let angle = sweep * Double(i) / Double(steps) * .pi / 180
            path.addLine(to: CGPoint(x: c.x + r * sin(angle), y: c.y - r * cos(angle)))
        }
        path.closeSubpath()
        return path
    }
}

// MARK: - Hero halo

/// The soft breathing glow behind the hero glyph while connecting (and briefly while
/// reasserting; stop it once the glyph turns `.blocked`). The only infinite animation in the app:
/// it runs only while `isActive` and the scene is active. Reduce Motion: static. `size` is the
/// glyph's size; the halo is 1.6 times larger.
struct StatusGlyphHalo: View {
    let isActive: Bool
    let size: CGFloat

    @Environment(\.accessibilityReduceMotion) var reduceMotion
    @Environment(\.scenePhase) var scenePhase

    init(isActive: Bool, size: CGFloat) {
        self.isActive = isActive
        self.size = size
    }

    var body: some View {
        ZStack {
            if isActive {
                if reduceMotion || scenePhase != .active {
                    halo.opacity(0.6)
                        .transition(.opacity)
                } else {
                    PhaseAnimator([false, true]) { expanded in
                        halo
                            .scaleEffect(expanded ? 1.04 : 0.96)
                            .opacity(expanded ? 0.8 : 0.45)
                    } animation: { _ in
                        Motion.breathe
                    }
                    .transition(.opacity)
                }
            }
        }
        .frame(width: size * 1.6, height: size * 1.6)
        .animation(Motion.fade, value: isActive)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private var halo: some View {
        Circle().fill(
            RadialGradient(colors: [CuvenColor.accent.opacity(0.18), CuvenColor.accent.opacity(0)],
                           center: .center, startRadius: 0, endRadius: size * 0.8)
        )
    }
}
