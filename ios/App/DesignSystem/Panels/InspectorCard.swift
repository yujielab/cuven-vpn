import SwiftUI

/// The inspector card of R7 (「Card shadow ↻」): a title with an optional ↻ reset, then inner rows
/// 8 pt apart inside 12 pt of padding, so the rows' radius (10) is concentric with the card (22).
struct InspectorCard<Content: View>: View {
    private let title: String
    private let resetLabel: String
    private let onReset: (() -> Void)?
    private let content: Content

    init(_ title: String, resetLabel: String = "恢复默认", onReset: (() -> Void)? = nil,
         @ViewBuilder content: () -> Content) {
        self.title = title
        self.resetLabel = resetLabel
        self.onReset = onReset
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            HStack(alignment: .center, spacing: Space.s) {
                Text(title)
                    .font(.headline)
                    .foregroundStyle(CuvenColor.panelText)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: Space.xs)
                if let onReset {
                    Button(action: onReset) {
                        Image(systemName: "arrow.counterclockwise")
                            .font(.body.weight(.medium))
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .frame(width: PanelMetrics.minTapTarget, height: PanelMetrics.minTapTarget)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(PanelPressStyle())
                    .accessibilityLabel(resetLabel)
                }
            }
            .padding(.leading, Space.xxs)
            .frame(minHeight: PanelMetrics.minTapTarget)
            content
        }
        .padding(Space.s)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelSurface(PanelRadius.cardShape)
    }
}

/// R7's 「Style  Floating ⌄」: an inner row that opens a menu.
struct InspectorMenuRow<MenuContent: View>: View {
    private let title: String
    private let value: String
    private let menu: MenuContent

    init(_ title: String, value: String, @ViewBuilder menu: () -> MenuContent) {
        self.title = title
        self.value = value
        self.menu = menu()
    }

    var body: some View {
        Menu {
            menu
        } label: {
            HStack(spacing: Space.xs) {
                Text(title)
                    .font(.body)
                    .foregroundStyle(CuvenColor.panelText)
                Spacer(minLength: Space.s)
                Text(value)
                    .font(.body)
                    .foregroundStyle(CuvenColor.panelText)
                Image(systemName: "chevron.down")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, Space.m)
            .frame(maxWidth: .infinity, minHeight: PanelMetrics.fillRowHeight)
            .background(CuvenColor.panelInner, in: PanelRadius.nestedRowShape)
            .contentShape(PanelRadius.nestedRowShape)
        }
        .accessibilityLabel(title)
        .accessibilityValue(value)
    }
}

/// R7's fill-slider row: the grey row fills up to the value, a thin dark handle line marks the
/// edge, the label sits on the left and the value (tabular digits) on the right; optional tick
/// marks show the steps. The fill follows the finger, snapping to `step`, and the handle
/// thickens while dragging (each step crossed gives a selection haptic). Read-only rows have no
/// handle and print their allowed range under the row instead (VISUAL11 §3.2 throttle
/// parameters); VoiceOver reads them as static text 「可疑丢包率 3%，范围 1% 到 10%」.
struct FillSliderRow: View {
    private let title: String
    private let value: Binding<Double>
    private let range: ClosedRange<Double>
    private let step: Double?
    private let showsTicks: Bool
    private let format: (Double) -> String
    private let readOnly: Bool

    @State private var dragging = false
    @State private var haptics = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    /// 44 pt at the default size; grows with Dynamic Type so the label is never clipped.
    @ScaledMetric(relativeTo: .body) private var rowHeight: CGFloat = PanelMetrics.fillRowHeight

    /// An adjustable row.
    init(_ title: String, value: Binding<Double>, in range: ClosedRange<Double>, step: Double? = nil,
         showsTicks: Bool = false, format: @escaping (Double) -> String) {
        self.title = title
        self.value = value
        self.range = range
        self.step = step
        self.showsTicks = showsTicks
        self.format = format
        readOnly = false
    }

    /// A read-only row that shows `value` within its allowed `range`.
    init(_ title: String, readOnlyValue: Double, in range: ClosedRange<Double>,
         format: @escaping (Double) -> String) {
        self.title = title
        value = .constant(readOnlyValue)
        self.range = range
        step = nil
        showsTicks = false
        self.format = format
        readOnly = true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xxs) {
            row
            if readOnly {
                HStack {
                    Text(format(range.lowerBound))
                    Spacer(minLength: Space.s)
                    Text(format(range.upperBound))
                }
                .font(.caption.monospacedDigit())
                .foregroundStyle(CuvenColor.panelTextTertiary)
                .padding(.horizontal, Space.xxs)
                .accessibilityHidden(true)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue(spokenValue)
        .accessibilityAddTraits(readOnly ? .isStaticText : [])
        .modifier(AdjustableIfEditable(enabled: !readOnly && isEnabled, adjust: adjust))
    }

    private var fraction: Double {
        FillSliderMath.fraction(value: value.wrappedValue, range: range)
    }

    private var spokenValue: String {
        let current = format(value.wrappedValue)
        guard readOnly else { return current }
        return "\(current)，范围 \(format(range.lowerBound)) 到 \(format(range.upperBound))"
    }

    private var row: some View {
        GeometryReader { proxy in
            let width = proxy.size.width
            let edge = width * CGFloat(fraction)
            ZStack(alignment: .leading) {
                CuvenColor.panelInner
                CuvenColor.panelFill
                    .frame(width: edge)
                if showsTicks {
                    ForEach(FillSliderMath.tickFractions(range: range, step: step), id: \.self) { tick in
                        Rectangle()
                            .fill(CuvenColor.panelTextTertiary.opacity(0.45))
                            .frame(width: 1, height: 10)
                            .position(x: width * CGFloat(tick), y: proxy.size.height / 2)
                    }
                }
                if !readOnly {
                    Capsule()
                        .fill(CuvenColor.panelHandle)
                        .frame(width: dragging ? 3 : 2, height: min(18, proxy.size.height * 0.42))
                        .position(x: min(max(edge, 3), width - 3), y: proxy.size.height / 2)
                        .animation(reduceMotion ? nil : PanelMotion.press(dragging), value: dragging)
                }
                HStack {
                    Text(title)
                        .font(.body)
                        .foregroundStyle(CuvenColor.panelText)
                        .lineLimit(2)
                        .minimumScaleFactor(0.9)
                    Spacer(minLength: Space.s)
                    Text(format(value.wrappedValue))
                        .font(.body.monospacedDigit())
                        .foregroundStyle(CuvenColor.panelText)
                        .contentTransition(.opacity)
                }
                .padding(.horizontal, Space.m)
            }
            .clipShape(PanelRadius.nestedRowShape)
            .contentShape(PanelRadius.nestedRowShape)
            .gesture(drag(width: width), including: readOnly || !isEnabled ? .none : .all)
        }
        .frame(height: max(rowHeight, PanelMetrics.fillRowHeight))
        .sensoryFeedback(.selection, trigger: haptics)
    }

    private func drag(width: CGFloat) -> some Gesture {
        DragGesture(minimumDistance: 0)
            .onChanged { gesture in
                dragging = true
                let next = FillSliderMath.value(
                    fraction: FillSliderMath.fraction(location: gesture.location.x, width: width),
                    range: range, step: step
                )
                if next != value.wrappedValue {
                    if step != nil { haptics += 1 }
                    value.wrappedValue = next
                }
            }
            .onEnded { _ in
                dragging = false
            }
    }

    private func adjust(_ direction: AccessibilityAdjustmentDirection) {
        let span = range.upperBound - range.lowerBound
        let delta = step ?? span / 10
        let raw = value.wrappedValue + (direction == .increment ? delta : -delta)
        value.wrappedValue = FillSliderMath.value(fraction: FillSliderMath.fraction(value: raw, range: range),
                                                  range: range, step: step)
        haptics += 1
    }
}

/// Adds the adjustable action only to an editable fill row.
private struct AdjustableIfEditable: ViewModifier {
    let enabled: Bool
    let adjust: (AccessibilityAdjustmentDirection) -> Void

    func body(content: Content) -> some View {
        if enabled {
            content.accessibilityAdjustableAction(adjust)
        } else {
            content
        }
    }
}
