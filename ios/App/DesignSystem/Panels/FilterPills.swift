import SwiftUI

// Filter pills (R3, R5) and the summary row under them. Both kinds wrap onto more lines when
// they do not fit, so nothing is cut off at large text sizes, and every pill keeps a 44 pt hit
// area around its 30–32 pt capsule.

// MARK: - Single select (R3 「To review 1 · Reviewed 3 · All 4」)

/// Outline pills; the selected one fills with the dark primary and the fill glides to the next
/// selection (`glide`). VoiceOver: buttons with the selected trait.
struct SingleFilterPills<Value: Hashable>: View {
    private let label: String
    private let items: [PanelPillItem<Value>]
    @Binding private var selection: Value

    @Namespace private var fillSpace
    @State private var taps = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast
    @ScaledMetric(relativeTo: .subheadline) private var height: CGFloat = PanelMetrics.singleFilterHeight

    init(_ label: String, items: [PanelPillItem<Value>], selection: Binding<Value>) {
        self.label = label
        self.items = items
        _selection = selection
    }

    var body: some View {
        PanelFlowLayout(spacing: Space.xs - 2, lineSpacing: Space.xs) {
            ForEach(items) { item in
                pill(item)
            }
        }
        .sensoryFeedback(.selection, trigger: taps)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
    }

    private func pill(_ item: PanelPillItem<Value>) -> some View {
        let selected = item.value == selection
        return Button {
            guard !selected else { return }
            withAnimation(PanelMotion.selection(PanelMotion.glide, reduceMotion)) { selection = item.value }
            taps += 1
        } label: {
            HStack(spacing: 6) {
                Text(item.title)
                    .font(.subheadline.weight(.medium))
                if let count = item.count {
                    Text(verbatim: "\(count)")
                        .font(.subheadline)
                        .monospacedDigit()
                        .opacity(0.7)
                        .contentTransition(.opacity)
                        .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: count)
                }
            }
            .foregroundStyle(selected ? CuvenColor.panelOnPrimary : CuvenColor.panelText)
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, Space.s)
            .frame(minHeight: height)
            .background {
                if selected {
                    Capsule()
                        .fill(CuvenColor.panelPrimary)
                        .matchedGeometryEffect(id: "fill", in: fillSpace)
                } else {
                    Capsule().strokeBorder(CuvenColor.panelChipBorder,
                                           lineWidth: max(1, HairlineMetrics.width(displayScale: displayScale, contrast: contrast)))
                }
            }
            .contentShape(Rectangle().inset(by: -(PanelMetrics.minTapTarget - height) / 2))
        }
        .buttonStyle(PanelPressStyle())
        .accessibilityLabel(FilterSelection.spokenLabel(title: item.title, count: item.count))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

// MARK: - Multi select (R5 「✓ Lead 2 · Qualified 2 · ✓ Proposal 3」)

/// Outline chips; a selected chip takes the blue tint with a 40 % blue border and a ✓ that
/// scales 0.6 → 1 with a fade in 160 ms (`quick`). An empty selection shows everything.
/// VoiceOver: toggle buttons whose label includes the count.
struct MultiFilterPills<Value: Hashable>: View {
    private let label: String
    private let items: [PanelPillItem<Value>]
    @Binding private var selection: Set<Value>

    @State private var taps = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast
    @ScaledMetric(relativeTo: .subheadline) private var height: CGFloat = PanelMetrics.multiFilterHeight

    init(_ label: String, items: [PanelPillItem<Value>], selection: Binding<Set<Value>>) {
        self.label = label
        self.items = items
        _selection = selection
    }

    var body: some View {
        PanelFlowLayout(spacing: Space.xs, lineSpacing: Space.xs) {
            ForEach(items) { item in
                chip(item)
            }
        }
        .sensoryFeedback(.selection, trigger: taps)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
    }

    private func chip(_ item: PanelPillItem<Value>) -> some View {
        let selected = selection.contains(item.value)
        let border = max(1, HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
        return Button {
            withAnimation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion)) {
                selection = FilterSelection.toggling(item.value, in: selection)
            }
            taps += 1
        } label: {
            HStack(spacing: 6) {
                if selected {
                    Image(systemName: "checkmark")
                        .font(.footnote.weight(.bold))
                        .foregroundStyle(CuvenColor.panelAccentText)
                        .transition(reduceMotion ? .opacity : AnyTransition.scale(scale: 0.6).combined(with: .opacity))
                        .accessibilityHidden(true)
                }
                Text(item.title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(selected ? CuvenColor.panelAccentTintText : CuvenColor.panelText)
                if let count = item.count {
                    Text(verbatim: "\(count)")
                        .font(.subheadline)
                        .monospacedDigit()
                        .foregroundStyle(selected ? CuvenColor.panelAccentTintText : CuvenColor.panelTextSecondary)
                        .contentTransition(.opacity)
                        .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: count)
                }
            }
            .lineLimit(1)
            .fixedSize()
            .padding(.leading, selected ? Space.s - 2 : Space.s)
            .padding(.trailing, Space.s)
            .frame(minHeight: height)
            .background(selected ? CuvenColor.panelAccentTint : Color.clear, in: Capsule())
            .overlay {
                Capsule().strokeBorder(selected ? CuvenColor.panelAccent.opacity(0.4) : CuvenColor.panelChipBorder,
                                       lineWidth: border)
            }
            .contentShape(Rectangle().inset(by: -(PanelMetrics.minTapTarget - height) / 2))
        }
        .buttonStyle(PanelPressStyle())
        .accessibilityLabel(FilterSelection.spokenLabel(title: item.title, count: item.count))
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityHint(selected ? "点按取消筛选" : "点按筛选")
    }
}

// MARK: - Summary row (R5 「5 of 10 deals · Clear · $54,950」)

/// 「5 / 10 条 · 清除」 with an optional trailing value. 清除 shows only while a filter narrows the
/// list.
struct FilterSummaryRow: View {
    private let shown: Int
    private let total: Int
    private let unit: String
    private let trailing: String?
    private let onClear: (() -> Void)?

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(shown: Int, total: Int, unit: String, trailing: String? = nil, onClear: (() -> Void)?) {
        self.shown = shown
        self.total = total
        self.unit = unit
        self.trailing = trailing
        self.onClear = onClear
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Text(FilterSelection.summary(shown: shown, total: total, unit: unit))
                .font(.subheadline)
                .monospacedDigit()
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .contentTransition(.opacity)
                .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: shown)
            if let onClear {
                Button("清除", action: onClear)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(CuvenColor.panelText)
                    .buttonStyle(PanelPressStyle())
                    .frame(minHeight: PanelMetrics.minTapTarget)
                    .contentShape(Rectangle().inset(by: -Space.xs))
                    .transition(.opacity)
                    .accessibilityHint("显示全部")
            }
            Spacer(minLength: 0)
            if let trailing {
                Text(trailing)
                    .font(.subheadline.weight(.medium))
                    .monospacedDigit()
                    .foregroundStyle(CuvenColor.panelText)
            }
        }
        .frame(minHeight: PanelMetrics.minTapTarget)
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: onClear == nil)
    }
}
