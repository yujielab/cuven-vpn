import SwiftUI

/// 「滑动以启动」 (SPEC10 figure 3 and §1, measured by VISUAL11 C1/C9): an 80 pt solid card-colour
/// track with 24 pt continuous corners (figure 3 is a white control on grey; no glass), a 52 pt
/// blue knob 14 pt from the edges carrying a white arrow, the title in the accent blue and a
/// tertiary subtitle.
///
/// - Press: the knob shrinks to 0.97 within 100 ms and its shadow tightens; the capsule stays.
/// - Drag: the knob follows the finger exactly; the text in front of it softens glyph by glyph
///   (`GlyphBandText`) and comes back when the finger drags back.
/// - Release below 85 % of the travel: the knob glides home in 280 ms. Past it: a light haptic,
///   the knob settles at the right end, the arrow cross-fades into a progress ring in 160 ms and
///   「正在测速」 surfaces in the left part of the track.
/// - Tapping the ring stops the test (「已停止」). A finished test fills the ring, cross-fades it
///   into a checkmark with a success haptic, and 1.2 s later the knob glides back to
///   「滑动以重新测速」.
/// - VoiceOver: one button, 「开始测速」 or 「停止测速」, no dragging needed; its value is the
///   state, and phase changes are announced politely.
///
/// The control derives everything from `phase` and `progress`; it calls `onStart` once per slide
/// and `onStop` once per tap on the ring.
struct SlideToStartControl: View {
    private let phase: SpeedTestPhase
    private let progress: Double
    private let subtitle: String
    private let isEnabled: Bool
    private let onStart: () -> Void
    private let onStop: () -> Void

    /// - Parameters:
    ///   - phase: the engine's phase.
    ///   - progress: 0…1 over the whole test, for the ring.
    ///   - subtitle: the current server's name, 「未连接 · 直连测速」, or the reason the control is
    ///     disabled (「正在连接，稍后再测」, 「正在重连，暂不能测速」).
    ///   - isEnabled: whether a test may start now (a running test can always be stopped).
    init(phase: SpeedTestPhase, progress: Double, subtitle: String, isEnabled: Bool = true,
         onStart: @escaping () -> Void, onStop: @escaping () -> Void) {
        self.phase = phase
        self.progress = progress
        self.subtitle = subtitle
        self.isEnabled = isEnabled
        self.onStart = onStart
        self.onStop = onStop
    }

    private enum KnobGlyph: Hashable { case arrow, ring, check, alert }

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme

    @State private var stage: SlideStage = .rest
    /// The knob's offset from rest while it is at rest or being dragged (at the right end the
    /// knob sits at `travel`, whatever the width).
    @State private var offset: CGFloat = 0
    @State private var pressed = false
    @State private var trackWidth: CGFloat = 0
    @State private var glyph: KnobGlyph = .arrow
    @State private var ringProgress: Double = 0
    @State private var latestPhase: SpeedTestPhase = .idle
    @State private var appeared = false
    @State private var triggerFeedback = 0
    @State private var successFeedback = 0

    private static let height: CGFloat = 80
    private static let knob: CGFloat = 52
    private static let inset: CGFloat = (height - knob) / 2
    private static let radius: CGFloat = 24
    /// Knob to text at rest.
    private static let textGap: CGFloat = Space.s
    private static let textLeading: CGFloat = inset + knob + textGap

    private var travel: CGFloat {
        SlideGeometry.travel(trackWidth: trackWidth, knobDiameter: Self.knob, inset: Self.inset)
    }

    /// Where the knob is drawn, from rest.
    private var knobOffset: CGFloat {
        stage == .rest ? min(offset, travel) : travel
    }

    /// Accepts a slide now.
    private var canSlide: Bool { stage == .rest && isEnabled }

    var body: some View {
        ZStack(alignment: .leading) {
            restText
            statusLabel
            knob
                .padding(.leading, Self.inset)
                .offset(x: knobOffset)
        }
        .frame(maxWidth: .infinity, minHeight: Self.height, alignment: .leading)
        .background { SlideTrackSurface(radius: Self.radius) }
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { width in
            trackWidth = width
        }
        .sensoryFeedback(.impact(weight: .light), trigger: triggerFeedback)
        .sensoryFeedback(.success, trigger: successFeedback)
        .onAppear(perform: syncOnAppear)
        .onChange(of: phase) { _, newPhase in
            latestPhase = newPhase
            follow(newPhase)
            if let announcement = SlideStage.announcement(for: newPhase) {
                SpeedAnnouncer.announcePolitely(announcement)
            }
        }
        .onChange(of: progress) { _, newProgress in
            guard stage == .running, glyph == .ring else { return }
            withAnimation(SpeedMotion.ring) { ringProgress = max(ringProgress, clamped(newProgress)) }
        }
        .task(id: stage) { await holdThenReturn() }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(stage.accessibilityLabel))
        .accessibilityValue(Text(accessibilityState))
        .accessibilityHint(Text(accessibilityHint))
        .accessibilityAddTraits(.isButton)
        .accessibilityAction { activate() }
        .disabled(stage == .rest && !isEnabled)
    }

    // MARK: Text

    /// Title and subtitle to the right of the knob at rest; both soften in front of the knob.
    private var restText: some View {
        // The knob's front edge measured from the text's leading edge: the front sits at
        // inset + offset + knob in the track, the text at inset + knob + gap.
        let front = knobOffset - Self.textGap
        return VStack(alignment: .leading, spacing: Space.hair) {
            GlyphBandText(SlideStage.title(for: phase), front: front, travelled: knobOffset)
                .font(.title3.weight(.medium))
                .foregroundStyle(isEnabled || stage != .rest ? CuvenColor.speedAccent : CuvenColor.textTertiary)
            GlyphBandText(subtitle, front: front, travelled: knobOffset)
                .font(.footnote)
                .foregroundStyle(CuvenColor.speedSubtitle)
        }
        .padding(.leading, Self.textLeading)
        .padding(.trailing, Space.l)
        .padding(.vertical, Space.s)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityHidden(true)
    }

    /// 「正在测速」, 「测速完成」, 「已停止」 or the failure, in the left part of the track while the
    /// knob is at the right end.
    private var statusLabel: some View {
        ZStack(alignment: .leading) {
            if let status = stage.statusText {
                Text(verbatim: status)
                    .id(status)
                    .fixedSize(horizontal: false, vertical: true)
                    .transition(.speedBlurFade(reduceMotion: reduceMotion))
            }
        }
        .font(.title3.weight(.medium))
        .foregroundStyle(statusColor)
        .padding(.leading, Space.xl)
        .padding(.trailing, Self.inset + Self.knob + Space.s)
        .padding(.vertical, Space.s)
        .frame(maxWidth: .infinity, alignment: .leading)
        .animation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.status, value: stage.statusText)
        .accessibilityHidden(true)
    }

    private var statusColor: Color {
        switch stage {
        case .outcome(.failed): CuvenColor.criticalText
        case .outcome(.stopped): CuvenColor.textSecondary
        default: CuvenColor.speedAccent
        }
    }

    // MARK: Knob

    private var knob: some View {
        let active = canSlide || stage != .rest
        return ZStack {
            if active {
                // Figure 3, sampled (VISUAL11 §1.5): a vertical blue gradient with a cyan glow on
                // the trailing side.
                Circle()
                    .fill(LinearGradient(colors: [CuvenColor.speedKnobTop, CuvenColor.speedKnobBottom],
                                         startPoint: .top, endPoint: .bottom))
                Circle()
                    .fill(RadialGradient(colors: [CuvenColor.speedKnobGlow, CuvenColor.speedKnobGlow.opacity(0)],
                                         center: UnitPoint(x: 0.92, y: 0.5), startRadius: 0,
                                         endRadius: Self.knob * 0.55))
            } else {
                // Disabled: flat grey, no gradient.
                Circle()
                    .fill(CuvenColor.speedKnobDisabled)
            }
            knobGlyph
        }
        .frame(width: Self.knob, height: Self.knob)
        // Pressed: the contact shadow tightens, like a fingertip pressing the knob.
        .shadow(color: active ? CuvenColor.speedKnobShadow.opacity(colorScheme == .dark ? 0.4 : 0.3) : .clear,
                radius: pressed ? 3 : 5, x: 0, y: pressed ? 2 : (colorScheme == .dark ? 3 : 4))
        .scaleEffect(pressed && !reduceMotion ? SpeedMotionTiming.pressScale : 1)
        .opacity(pressed && reduceMotion ? 0.85 : 1)
        .animation(pressed ? SpeedMotion.press : SpeedMotion.pressRelease, value: pressed)
        .contentShape(Circle())
        .gesture(knobGesture, including: stage == .rest && !isEnabled ? .none : .all)
    }

    /// Arrow, ring, checkmark and alert are stacked and cross-fade by opacity (160 ms), the same
    /// with Reduce Motion.
    private var knobGlyph: some View {
        ZStack {
            Image(systemName: "arrow.right")
                .font(.system(size: Self.knob * 0.36, weight: .semibold))
                .opacity(glyph == .arrow ? 1 : 0)
            ProgressRing(progress: ringProgress)
                .frame(width: Self.knob * 0.7, height: Self.knob * 0.7)
                .opacity(glyph == .ring ? (stage == .outcome(.stopped) ? 0.55 : 1) : 0)
            Image(systemName: "checkmark")
                .font(.system(size: Self.knob * 0.36, weight: .semibold))
                .opacity(glyph == .check ? 1 : 0)
            Image(systemName: "exclamationmark")
                .font(.system(size: Self.knob * 0.36, weight: .semibold))
                .opacity(glyph == .alert ? 1 : 0)
        }
        .foregroundStyle(Color.white)
        .animation(SpeedMotion.glyph, value: glyph)
        .animation(SpeedMotion.glyph, value: stage == .outcome(.stopped))
    }

    private var knobGesture: some Gesture {
        DragGesture(minimumDistance: 0, coordinateSpace: .global)
            .onChanged { value in
                if !pressed { pressed = true }
                guard canSlide else { return }
                // Follow the finger exactly: no animation in this transaction.
                offset = SlideGeometry.offset(translation: value.translation.width, travel: travel)
            }
            .onEnded { value in
                pressed = false
                switch stage {
                case .rest:
                    guard isEnabled else { return }
                    release(at: SlideGeometry.offset(translation: value.translation.width, travel: travel))
                case .running:
                    // A tap (not a slide) on the ring stops the test.
                    if abs(value.translation.width) < 12, abs(value.translation.height) < 12 { onStop() }
                case .outcome:
                    break
                }
            }
    }

    // MARK: Transitions

    private func release(at position: CGFloat) {
        if SlideGeometry.triggers(offset: position, travel: travel) {
            start()
        } else {
            withAnimation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.slideReturn) { offset = 0 }
        }
    }

    /// Past the trigger (or VoiceOver's activation): settle at the end, arrow → ring, start.
    private func start() {
        triggerFeedback &+= 1
        ringProgress = 0
        withAnimation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.slideSettle) {
            offset = travel
            stage = .running
        }
        withAnimation(SpeedMotion.glyph) { glyph = .ring }
        onStart()
    }

    /// Follows the engine's phase.
    private func follow(_ newPhase: SpeedTestPhase) {
        let next = stage.next(for: newPhase)
        guard next != stage else { return }
        switch next {
        case .running:
            if stage != .running { ringProgress = clamped(progress) }
            withAnimation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.slideSettle) { stage = .running }
            withAnimation(SpeedMotion.glyph) { glyph = .ring }
        case .outcome(.finished):
            stage = next
            // The ring completes, then cross-fades into the checkmark.
            withAnimation(SpeedMotion.ring) {
                ringProgress = 1
            } completion: {
                guard stage == .outcome(.finished) else { return }
                withAnimation(SpeedMotion.glyph) { glyph = .check }
                successFeedback &+= 1
            }
        case .outcome(.stopped):
            // The ring stays where the test stopped, dimmed.
            stage = next
        case .outcome(.failed):
            stage = next
            withAnimation(SpeedMotion.glyph) { glyph = .alert }
        case .rest:
            glideHome()
        }
    }

    /// After an outcome: hold, then glide home. While running: if the engine never started (its
    /// phase did not leave idle or the last result), give the knob back.
    private func holdThenReturn() async {
        switch stage {
        case .rest:
            return
        case .running:
            try? await Task.sleep(for: .seconds(SpeedMotionTiming.startTimeout))
            guard !Task.isCancelled, stage == .running, !SlideStage.isTesting(latestPhase) else { return }
            glideHome()
        case .outcome:
            guard let hold = stage.holdBeforeReturn else { return }
            try? await Task.sleep(for: .seconds(hold))
            guard !Task.isCancelled else { return }
            glideHome()
        }
    }

    private func glideHome() {
        withAnimation(reduceMotion ? SpeedMotion.reduced : SpeedMotion.slideReturn) {
            offset = 0
            stage = .rest
        }
        withAnimation(SpeedMotion.glyph) { glyph = .arrow }
    }

    private func syncOnAppear() {
        guard !appeared else { return }
        appeared = true
        latestPhase = phase
        stage = SlideStage.initial(for: phase)
        if stage == .running {
            glyph = .ring
            ringProgress = clamped(progress)
        }
    }

    // MARK: VoiceOver

    private func activate() {
        switch stage {
        case .rest:
            guard isEnabled else { return }
            start()
        case .running:
            onStop()
        case .outcome:
            guard isEnabled else { return }
            start()
        }
    }

    private var accessibilityState: String {
        switch stage {
        case .rest:
            return "\(SlideStage.title(for: phase))，\(subtitle)"
        case .running:
            let percent = Int((clamped(progress) * 100).rounded())
            return "正在测速，已完成百分之\(percent)"
        case .outcome:
            return stage.statusText ?? ""
        }
    }

    private var accessibilityHint: String {
        switch stage {
        case .rest: return isEnabled ? "无需滑动，轻点两下即可开始" : subtitle
        case .running: return "轻点两下停止，已测得的结果会保留"
        case .outcome: return ""
        }
    }

    private func clamped(_ value: Double) -> Double {
        value.isFinite ? min(max(value, 0), 1) : 0
    }
}

/// A white ring on the knob: a faint track and the progress arc from the top, clockwise.
private struct ProgressRing: View {
    let progress: Double

    var body: some View {
        ZStack {
            Circle()
                .stroke(Color.white.opacity(0.3), lineWidth: 3)
            Circle()
                .trim(from: 0, to: CGFloat(max(0.02, min(progress, 1))))
                .stroke(Color.white, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                .rotationEffect(.degrees(-90))
        }
        .padding(1.5)
    }
}

/// The slider's track (VISUAL11 §1.4): solid card colour with 24 pt continuous corners. Light: a
/// diffuse shadow below (figure 3's canvas darkens under it). Dark: no shadow and a 1 px white 6 %
/// rim. Increase Contrast: a border instead of the shadow.
private struct SlideTrackSurface: View {
    let radius: CGFloat

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.displayScale) private var displayScale

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        let line = HairlineMetrics.width(displayScale: displayScale, contrast: contrast)
        shape
            .fill(PageColor.card)
            .shadow(color: .black.opacity(colorScheme == .light && contrast != .increased ? 0.06 : 0),
                    radius: 10, x: 0, y: 6)
            .overlay {
                if contrast == .increased {
                    shape.strokeBorder(PageColor.hairline, lineWidth: line)
                } else if colorScheme == .dark {
                    shape.strokeBorder(Color.white.opacity(0.06), lineWidth: line)
                }
            }
    }
}
