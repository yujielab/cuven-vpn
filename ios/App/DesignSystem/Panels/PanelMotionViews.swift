import SwiftUI

// Motion building blocks shared by the Panels components (VISUAL11 §2):
// - the disclosure (`expand`): top-anchored; opening moves the bottom edge and the new content
//   clears a 2 pt blur behind a soft edge that travels down; closing fades the content first
//   (`quick`), then retracts the edge. Under Reduce Motion the height jumps and content fades.
// - a count that ticks with the score bars (`fill`);
// - a flow layout for chips and for event text.

// MARK: - Disclosure

/// New content clearing a 2 pt blur while a soft mask edge moves from its top to its bottom.
struct PanelRevealModifier: ViewModifier, Animatable {
    var progress: Double

    var animatableData: Double {
        get { progress }
        set { progress = newValue }
    }

    func body(content: Content) -> some View {
        let feather = 0.2
        let edge = progress * (1 + feather)
        content
            .blur(radius: PanelMotion.revealBlur * CGFloat(1 - min(max(progress, 0), 1)))
            .mask(alignment: .top) {
                LinearGradient(
                    stops: [
                        .init(color: .black, location: CGFloat(min(max(edge - feather, 0), 1))),
                        .init(color: .black.opacity(0), location: CGFloat(min(max(edge, 0.0001), 1))),
                    ],
                    startPoint: .top, endPoint: .bottom
                )
            }
    }
}

extension AnyTransition {
    /// Inserted with the reveal; removed at once (the content has already faded).
    static func panelReveal(_ reduceMotion: Bool) -> AnyTransition {
        reduceMotion
            ? .opacity
            : .asymmetric(
                insertion: .modifier(active: PanelRevealModifier(progress: 0), identity: PanelRevealModifier(progress: 1)),
                removal: .identity
            )
    }
}

/// The two flags of a disclosure: `expanded` puts the content in the layout, `visible` is its
/// opacity. Closing clears `visible` first, so the content fades before the edge moves.
struct PanelDisclosureState: Equatable {
    var expanded = false
    var visible = false
}

@MainActor
enum PanelDisclosure {
    static func toggle(_ state: Binding<PanelDisclosureState>, reduceMotion: Bool) {
        if state.wrappedValue.expanded {
            close(state, reduceMotion: reduceMotion)
        } else {
            withAnimation(PanelMotion.adaptive(PanelMotion.expand, reduceMotion)) {
                state.wrappedValue = PanelDisclosureState(expanded: true, visible: true)
            }
        }
    }

    static func close(_ state: Binding<PanelDisclosureState>, reduceMotion: Bool) {
        guard state.wrappedValue.expanded else { return }
        if reduceMotion {
            withAnimation(PanelMotion.reduced) { state.wrappedValue = PanelDisclosureState() }
            return
        }
        withAnimation(PanelMotion.quick) { state.wrappedValue.visible = false }
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: UInt64(PanelMotion.quickDuration * 1_000_000_000))
            // Reopened meanwhile: leave it open.
            guard !state.wrappedValue.visible else { return }
            withAnimation(PanelMotion.expand) { state.wrappedValue.expanded = false }
        }
    }
}

extension View {
    /// The content of a disclosure: revealed on insertion, faded by `visible`.
    func panelDisclosureContent(_ state: PanelDisclosureState, reduceMotion: Bool) -> some View {
        opacity(state.visible ? 1 : 0)
            .transition(.panelReveal(reduceMotion))
    }
}

/// The disclosure chevron: 15 pt, rotating 180° with the disclosure.
struct PanelDisclosureChevron: View {
    let expanded: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Image(systemName: "chevron.down")
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(CuvenColor.panelTextTertiary)
            .rotationEffect(.degrees(expanded ? 180 : 0))
            .animation(reduceMotion ? nil : PanelMotion.expand, value: expanded)
            .accessibilityHidden(true)
    }
}

// MARK: - Counting number

/// A whole-percent reading that counts with its animation (the score bars' `fill`), in tabular
/// digits so the width never jumps.
struct PanelCountingPercent: View, Animatable {
    var value: Double

    var animatableData: Double {
        get { value }
        set { value = newValue }
    }

    var body: some View {
        Text(verbatim: "\(Int(value.rounded()))%")
            .monospacedDigit()
    }
}

// MARK: - Flow layout

/// Lays subviews out in lines, wrapping when the next one does not fit; each line is centred
/// vertically. Used for filter chips and for event text atoms.
struct PanelFlowLayout: SwiftUI.Layout {
    var spacing: CGFloat = Space.xs
    var lineSpacing: CGFloat = Space.xs

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let lines = arrange(subviews, width: proposal.width ?? .infinity)
        let width = lines.map(\.width).max() ?? 0
        let height = lines.map(\.height).reduce(0, +) + lineSpacing * CGFloat(max(lines.count - 1, 0))
        return CGSize(width: width, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for line in arrange(subviews, width: bounds.width) {
            var x = bounds.minX
            for (index, size) in line.items {
                subviews[index].place(at: CGPoint(x: x, y: y + (line.height - size.height) / 2),
                                      anchor: .topLeading, proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += line.height + lineSpacing
        }
    }

    private struct Line {
        var items: [(Int, CGSize)] = []
        var width: CGFloat = 0
        var height: CGFloat = 0
    }

    private func arrange(_ subviews: Subviews, width: CGFloat) -> [Line] {
        var lines: [Line] = []
        var line = Line()
        for index in subviews.indices {
            var size = subviews[index].sizeThatFits(.unspecified)
            size.width = min(size.width, width)
            let needed = line.items.isEmpty ? size.width : line.width + spacing + size.width
            if !line.items.isEmpty && needed > width {
                lines.append(line)
                line = Line()
            }
            line.width = line.items.isEmpty ? size.width : line.width + spacing + size.width
            line.height = max(line.height, size.height)
            line.items.append((index, size))
        }
        if !line.items.isEmpty { lines.append(line) }
        return lines
    }
}

// MARK: - Equal widths

/// Lays its subviews out in one row that fills the offered width: equal widths when every one
/// fits its equal share, otherwise each gets its own width plus an equal part of what is left
/// (like a segmented control that apportions by content). Its ideal width is the sum of the
/// subviews' ideal widths, so `ViewThatFits` falls back only when the text really does not fit.
struct PanelEqualWidthStack: SwiftUI.Layout {
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard !subviews.isEmpty else { return .zero }
        let ideals = subviews.map { $0.sizeThatFits(.unspecified) }
        let natural = ideals.map(\.width).reduce(0, +)
        let height = ideals.map(\.height).max() ?? 0
        return CGSize(width: proposal.width ?? natural, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        guard !subviews.isEmpty else { return }
        let ideals = subviews.map { $0.sizeThatFits(.unspecified).width }
        let widths = SegmentWidths.apportion(ideals: ideals, total: bounds.width)
        var x = bounds.minX
        for index in subviews.indices {
            subviews[index].place(at: CGPoint(x: x, y: bounds.minY), anchor: .topLeading,
                                  proposal: ProposedViewSize(width: widths[index], height: bounds.height))
            x += widths[index]
        }
    }
}
