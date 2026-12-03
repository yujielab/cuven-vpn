import SwiftUI

// Adaptive layout (GUIDELINES-UI §1.3–1.5, SPEC-UI §8.4). The size class decides chrome only
// (system TabView or the floating rail); screen margins and content columns come from the
// measured width, never from the device model, the orientation or `UIScreen`.

// MARK: - Screen margins (K1)

extension View {
    /// The horizontal screen margin (K1) of a scrolling screen. Put it on the ScrollView, once per
    /// screen. The system container margin is 16–20 pt on iPhone and asymmetric on iPhone Duo;
    /// until `ContentMarginGuide` is verified in a shipping SDK, the fallback applies on every OS:
    /// 16 pt when the scroll view, measured with its horizontal safe area, is narrower than
    /// 414 pt, else 20 pt. That is the width the navigation bar picks its title margin from, so
    /// cards stay on the title's edge also next to the Duo vertical bar. The margin is added to
    /// the safe area, so the Duo vertical bar and the floating rail come on top of it, and scroll
    /// indicators stay at the edge.
    func cuvenScreenMargins() -> some View {
        modifier(ScreenMarginsModifier())
    }

    /// Reports this view's width into `width` on appear and whenever it changes, from a
    /// GeometryReader in the background, so measuring never changes layout.
    func cuvenReadWidth(_ width: Binding<CGFloat>) -> some View {
        background {
            GeometryReader { proxy in
                Color.clear
                    .onAppear { width.wrappedValue = proxy.size.width }
                    .onChange(of: proxy.size.width) { _, newWidth in width.wrappedValue = newWidth }
            }
        }
    }
}

private struct ScreenMarginsModifier: ViewModifier {
    @State private var containerWidth: CGFloat = 0

    func body(content: Content) -> some View {
        content
            .contentMargins(.horizontal, Layout.screenMargin(forContainerWidth: containerWidth),
                            for: .scrollContent)
            .background {
                // Includes the horizontal safe area (the Duo vertical bar, a notch in landscape),
                // like the navigation bar's own title margin.
                GeometryReader { proxy in
                    Color.clear
                        .onAppear { containerWidth = proxy.size.width }
                        .onChange(of: proxy.size.width) { _, width in containerWidth = width }
                }
                .ignoresSafeArea(.container, edges: .horizontal)
            }
    }
}

// MARK: - Columns

/// Column rules (GUIDELINES-UI §1.5): two equal columns when the available content width W holds
/// two Dynamic-Type-scaled `twoColumnMin` columns plus the 24 pt gutter, never at accessibility
/// sizes; tiles per row are the largest even count (or 1) that fits. Switch between one and two
/// columns with `AnyLayout(HStackLayout / VStackLayout)` so view identity, scroll position and
/// glyph state survive folding and unfolding.
enum CuvenColumns {
    /// - Parameters:
    ///   - width: the content width between the screen margins, capped by the page maximum.
    ///   - columnMin: `Layout.columnMinWidth` scaled with `@ScaledMetric(relativeTo: .body)`.
    static func isTwoColumn(width: CGFloat, columnMin: CGFloat, dynamicTypeSize: DynamicTypeSize) -> Bool {
        !dynamicTypeSize.isAccessibilitySize && width >= 2 * columnMin + Layout.columnGap
    }

    /// The width of one column of the two-column layout, or the whole width in one column.
    static func columnWidth(width: CGFloat, twoColumns: Bool) -> CGFloat {
        twoColumns ? max(0, (width - Layout.columnGap) / 2) : width
    }

    /// The largest allowed tile count per row that fits `width` (never 3: even counts divide
    /// cleanly on the fold).
    static func tilesPerRow(width: CGFloat, minimum: CGFloat, spacing: CGFloat = Layout.cardGap,
                            allowed: [Int] = [4, 2, 1]) -> Int {
        for count in allowed.sorted(by: >) {
            let needed = CGFloat(count) * minimum + CGFloat(count - 1) * spacing
            if needed <= width { return count }
        }
        return allowed.min() ?? 1
    }
}
