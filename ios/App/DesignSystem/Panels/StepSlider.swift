import SwiftUI

/// One stop of a `StepSlider`.
struct StepSliderStop<Value: Hashable>: Identifiable {
    let value: Value
    let title: String
    /// The hint line while this stop is selected (R6: 「About 30 sources and 1 min per run.」).
    var hint: String?
    /// The hint's symbol (a 15 pt SF Symbol).
    var hintSymbol: String?

    var id: Value { value }

    init(_ value: Value, title: String, hint: String? = nil, hintSymbol: String? = nil) {
        self.value = value
        self.title = title
        self.hint = hint
        self.hintSymbol = hintSymbol
    }
}

/// The stepped slider of R6: a 4 pt track, filled in the dark primary up to the knob; 8 pt stop
/// dots, filled left of the knob and hollow rings to the right; a 28 pt white knob with a soft
/// shadow. Above it the title on the left and the selected stop with its 「推荐」 badge on the
/// right; under it the end labels and a hint line with a symbol.
///
/// Motion (SPEC11 §2.1): the knob follows the finger; each stop it passes gives a selection
/// haptic; on release it snaps to the nearest stop (`snap`, 220 ms) and only then changes the
/// binding. The value label cross-fades in 120 ms. Under Reduce Motion the knob still follows the
/// finger and the snap is a short fade. VoiceOver: an adjustable element, 「平衡，推荐」.
struct StepSlider<Value: Hashable>: View {
    private let title: String
    private let stops: [StepSliderStop<Value>]
    @Binding private var selection: Value
    private let recommended: Value?
    private let info: String?
    private let lock: PanelRowLock
    private let changed: Bool

    /// The knob's fraction while a finger holds it; nil at rest.
    @State private var dragFraction: Double?
    @State private var haptics = 0

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.displayScale) private var displayScale

    private let knob = PanelMetrics.stepKnob

    init(_ title: String, stops: [StepSliderStop<Value>], selection: Binding<Value>, recommended: Value? = nil,
         info: String? = nil, lock: PanelRowLock = .none, changed: Bool = false) {
        self.title = title
        self.stops = stops
        _selection = selection
        self.recommended = recommended
        self.info = info
        self.lock = lock
        self.changed = changed
    }

    private var interactive: Bool { isEnabled && lock == .none && stops.count > 1 }

    private var selectedIndex: Int {
        stops.firstIndex(where: { $0.value == selection }) ?? 0
    }

    /// Where the knob is: under the finger, or at the selected stop.
    private var position: Double {
        dragFraction ?? StepSliderMath.fraction(index: selectedIndex, count: stops.count)
    }

    /// The stop the label shows: the nearest one while dragging.
    private var shownIndex: Int {
        dragFraction.map { StepSliderMath.nearestIndex(fraction: $0, count: stops.count) } ?? selectedIndex
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            track
                .padding(.top, Space.s)
            endLabels
                .padding(.top, Space.xxs)
            if let hint = stops[safe: shownIndex]?.hint {
                hintLine(hint, symbol: stops[safe: shownIndex]?.hintSymbol)
                    .padding(.top, Space.s)
            }
        }
        .padding(.vertical, PanelMetrics.rowPaddingDouble)
        .frame(maxWidth: .infinity, alignment: .leading)
        .sensoryFeedback(.selection, trigger: haptics)
        .panelRow()
    }

    // MARK: Header

    private var header: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                titleLine
                Spacer(minLength: Space.xs)
                valueLabel
            }
            VStack(alignment: .leading, spacing: Space.xxs) {
                titleLine
                valueLabel
            }
        }
    }

    private var titleLine: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(title)
                .font(.body)
                .foregroundStyle(CuvenColor.panelText)
                .accessibilityHidden(true)
            if let info {
                PanelInfoButton(title, text: info)
                    .cuvenCenterOnFirstLine(of: .body)
            }
        }
    }

    private var valueLabel: some View {
        let stop = stops[safe: shownIndex]
        return HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            Text(stop?.title ?? "")
                .font(.body)
                .foregroundStyle(CuvenColor.panelText)
                .contentTransition(.opacity)
                .id(shownIndex)
                .transition(.opacity)
            if let recommended, stop?.value == recommended {
                PanelBadgeLabel(badge: .recommended)
                    .transition(.opacity)
            }
            if lock == .locked {
                PanelLockGlyph()
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: shownIndex)
        .accessibilityHidden(true)
    }

    // MARK: Track

    private var track: some View {
        GeometryReader { proxy in
            let width = proxy.size.width
            let center = StepSliderMath.knobCenter(fraction: position, width: width, knob: knob)
            let midY = proxy.size.height / 2
            ZStack(alignment: .topLeading) {
                // Empty part, then the filled part up to the knob.
                Capsule()
                    .fill(CuvenColor.panelTrack)
                    .frame(width: max(width - knob, 0), height: PanelMetrics.stepTrack)
                    .position(x: width / 2, y: midY)
                Capsule()
                    .fill(CuvenColor.panelPrimary)
                    .frame(width: max(center - knob / 2, 0), height: PanelMetrics.stepTrack)
                    .position(x: knob / 2 + max(center - knob / 2, 0) / 2, y: midY)
                ForEach(Array(stops.indices), id: \.self) { index in
                    let fraction = StepSliderMath.fraction(index: index, count: stops.count)
                    stopDot(filled: fraction <= position + 0.0001)
                        .position(x: StepSliderMath.knobCenter(fraction: fraction, width: width, knob: knob), y: midY)
                }
                knobView
                    .position(x: center, y: midY)
            }
            .contentShape(Rectangle())
            .gesture(drag(width: width), including: interactive ? .all : .none)
        }
        .frame(height: PanelMetrics.minTapTarget)
        .opacity(isEnabled || lock == .locked ? 1 : 0.45)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue(spokenValue)
        .accessibilityHint(changed ? "未保存的更改" : "")
        .accessibilityAdjustableAction { direction in
            guard interactive else { return }
            let next = StepSliderMath.stepped(index: selectedIndex, by: direction == .increment ? 1 : -1,
                                              count: stops.count)
            guard next != selectedIndex else { return }
            withAnimation(PanelMotion.adaptive(PanelMotion.snap, reduceMotion)) {
                selection = stops[next].value
            }
            haptics += 1
        }
    }

    private var spokenValue: String {
        guard let stop = stops[safe: selectedIndex] else { return "" }
        let recommendedSuffix = stop.value == recommended ? "，推荐" : ""
        let locked = lock == .locked ? "，已锁定" : ""
        return stop.title + recommendedSuffix + locked
    }

    private func stopDot(filled: Bool) -> some View {
        ZStack {
            if filled {
                Circle().fill(CuvenColor.panelPrimary)
            } else {
                Circle().fill(CuvenColor.panelCard)
                Circle().strokeBorder(CuvenColor.panelTrack, lineWidth: 1.5)
            }
        }
        .frame(width: PanelMetrics.stepDot, height: PanelMetrics.stepDot)
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: filled)
    }

    private var knobView: some View {
        let pressed = dragFraction != nil
        let shadow = colorScheme == .light && contrast != .increased
        return Circle()
            .fill(Color.white)
            .overlay {
                Circle().strokeBorder(CuvenColor.panelHairline, lineWidth: max(0.5, 1 / max(displayScale, 1)))
            }
            .shadow(color: .black.opacity(shadow ? (pressed ? 0.12 : 0.15) : (colorScheme == .dark ? 0.4 : 0)),
                    radius: pressed ? 3 : 4, x: 0, y: pressed ? 1 : 2)
            .frame(width: knob, height: knob)
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : PanelMotion.press(pressed), value: pressed)
            .panelChangedDot(changed)
    }

    // MARK: Gesture

    private func drag(width: CGFloat) -> some Gesture {
        DragGesture(minimumDistance: 0)
            .onChanged { value in
                let fraction = StepSliderMath.fraction(location: value.location.x, width: width, knob: knob)
                let previous = position
                let crossed = StepSliderMath.crossedStops(from: previous, to: fraction, count: stops.count)
                if dragFraction == nil {
                    // Touch-down away from the knob: it moves to the finger with the snap.
                    withAnimation(PanelMotion.adaptive(PanelMotion.snap, reduceMotion)) { dragFraction = fraction }
                } else {
                    dragFraction = fraction
                }
                if !crossed.isEmpty { haptics += 1 }
            }
            .onEnded { _ in
                let index = StepSliderMath.nearestIndex(fraction: position, count: stops.count)
                withAnimation(PanelMotion.adaptive(PanelMotion.snap, reduceMotion)) {
                    dragFraction = nil
                    if stops[index].value != selection {
                        selection = stops[index].value
                    }
                }
            }
    }

    // MARK: Labels

    private var endLabels: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(stops.first?.title ?? "")
            Spacer(minLength: Space.s)
            Text(stops.last?.title ?? "")
        }
        .font(.subheadline)
        .foregroundStyle(CuvenColor.panelTextSecondary)
        .accessibilityHidden(true)
    }

    private func hintLine(_ text: String, symbol: String?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .accessibilityHidden(true)
            }
            Text(text)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .id(shownIndex)
        .transition(.opacity)
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: shownIndex)
    }
}

extension Array {
    /// The element at `index`, or nil when it is out of range.
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}
