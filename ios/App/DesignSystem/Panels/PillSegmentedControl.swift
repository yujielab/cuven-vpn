import SwiftUI

/// One item of a segmented track or a filter row.
struct PanelPillItem<Value: Hashable>: Identifiable {
    let value: Value
    let title: String
    var count: Int?

    var id: Value { value }

    init(_ value: Value, title: String, count: Int? = nil) {
        self.value = value
        self.title = title
        self.count = count
    }
}

/// The segmented pill control of R1 (「All 8 · Changed 4 · Failing in v4 2」): a 36 pt capsule
/// track in `panelInner` with a white selected pill inset 3 pt. The pill slides between items
/// (`glide`, 280 ms, no overshoot; a jump under Reduce Motion) and counts cross-fade (`tick`).
///
/// `equal` gives every item the same width (传输方式); `leading` sizes items to their text and
/// starts them on the leading edge (R1's filter). When the items do not fit — accessibility text
/// sizes — the control becomes a menu row. VoiceOver reads each item as a button with the
/// selected trait.
struct PillSegmentedControl<Value: Hashable>: View {
    enum Distribution {
        case equal, leading
    }

    private let label: String
    private let items: [PanelPillItem<Value>]
    @Binding private var selection: Value
    private let distribution: Distribution

    @Namespace private var pillSpace
    @State private var taps = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    init(_ label: String, items: [PanelPillItem<Value>], selection: Binding<Value>,
         distribution: Distribution = .equal) {
        self.label = label
        self.items = items
        _selection = selection
        self.distribution = distribution
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            track
            menu
        }
        .sensoryFeedback(.selection, trigger: taps)
    }

    /// The item the pill sits on.
    private var shown: Value? {
        PillSelection.resolved(selection, in: items.map(\.value))
    }

    private var track: some View {
        Group {
            switch distribution {
            case .equal:
                PanelEqualWidthStack {
                    ForEach(items) { item in
                        segment(item)
                    }
                }
            case .leading:
                HStack(spacing: 0) {
                    ForEach(items) { item in
                        segment(item)
                    }
                    Spacer(minLength: 0)
                }
            }
        }
        .padding(PanelMetrics.segmentedInset)
        .frame(minHeight: PanelMetrics.segmentedHeight)
        .background(CuvenColor.panelInner, in: Capsule())
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
    }

    private func segment(_ item: PanelPillItem<Value>) -> some View {
        let selected = item.value == shown
        return Button {
            choose(item.value)
        } label: {
            HStack(spacing: 6) {
                Text(item.title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(selected ? CuvenColor.panelText : CuvenColor.panelTextSecondary)
                if let count = item.count {
                    Text(verbatim: "\(count)")
                        .font(.subheadline)
                        .monospacedDigit()
                        .foregroundStyle(CuvenColor.panelTextTertiary)
                        .contentTransition(.opacity)
                        .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: count)
                }
            }
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, Space.s)
            .frame(maxWidth: distribution == .equal ? .infinity : nil,
                   minHeight: PanelMetrics.segmentedHeight - 2 * PanelMetrics.segmentedInset)
            .background {
                if selected {
                    Capsule()
                        .fill(CuvenColor.panelSegmentPill)
                        .shadow(color: .black.opacity(pillShadow ? 0.08 : 0), radius: 1.5, x: 0, y: 1)
                        .matchedGeometryEffect(id: "pill", in: pillSpace)
                }
            }
            .contentShape(Capsule())
        }
        .buttonStyle(PanelPressStyle())
        .accessibilityLabel(FilterSelection.spokenLabel(title: item.title, count: item.count))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    /// The selected pill's shadow, light mode only (VISUAL11 §1.4).
    private var pillShadow: Bool {
        colorScheme == .light && contrast != .increased
    }

    /// Accessibility text sizes: a full-width menu row with the same choices.
    private var menu: some View {
        Menu {
            ForEach(items) { item in
                Toggle(isOn: Binding(
                    get: { item.value == shown },
                    set: { isOn in if isOn { choose(item.value) } }
                )) {
                    Text(item.count.map { "\(item.title) \($0)" } ?? item.title)
                }
            }
        } label: {
            HStack(spacing: Space.s) {
                Text(label)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                Spacer(minLength: Space.xs)
                Text(items.first(where: { $0.value == shown })?.title ?? "")
                    .font(.body.weight(.medium))
                    .foregroundStyle(CuvenColor.panelText)
                PanelRowChevron(kind: .menu)
            }
            .padding(.horizontal, Space.m - 2)
            .frame(maxWidth: .infinity, minHeight: PanelMetrics.minTapTarget)
            .background(CuvenColor.panelInner, in: PanelRadius.stripShape)
        }
        .accessibilityLabel(label)
        .accessibilityValue(items.first(where: { $0.value == shown })?.title ?? "")
    }

    private func choose(_ value: Value) {
        guard value != selection else { return }
        withAnimation(PanelMotion.selection(PanelMotion.glide, reduceMotion)) {
            selection = value
        }
        taps += 1
    }
}
