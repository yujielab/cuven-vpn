import SwiftUI

// Pages, headers, cards and sections of the Panels language (SPEC11 §2.1, refs R1–R7).
//
// Page anatomy (R6, VISUAL11 §1.2 and §3.3):
// - the light-grey canvas, one readable column inside the 16/20 pt screen margins;
// - a header: an optional small-caps eyebrow, the title (28 pt on a tab root, 22 pt on a
//   sub-page), a one-line description; then 24 pt;
// - sections: a small grey label on the card's text inset, 8 pt, a white card, an optional
//   footnote 8 pt below; 24 pt to the next label.
// The navigation bar stays inline and empty at the top (the header is the title); its title
// fades in once the header's title has scrolled under the bar.

// MARK: - Page

struct PanelPage<Banner: View, Content: View>: View {
    private let header: PanelPageHeader
    private let banner: Banner
    private let content: Content

    @State private var titleUnderBar = false
    @State private var barBottom: CGFloat = 0
    /// Opened in place inside the one screen's 「其它」 (`FoldedPage`): no scroll view, header or bar title of its own.
    @Environment(\.panelPageInline) private var inline

    init(_ title: String, eyebrow: String? = nil, description: String? = nil,
         level: PanelPageHeader.Level = .sub,
         @ViewBuilder banner: () -> Banner, @ViewBuilder content: () -> Content) {
        header = PanelPageHeader(title, eyebrow: eyebrow, description: description, level: level)
        self.banner = banner()
        self.content = content()
    }

    var body: some View {
        if inline {
            VStack(alignment: .leading, spacing: PanelMetrics.sectionGap) {
                Group { banner }
                    .padding(.bottom, PanelMetrics.bannerGap - PanelMetrics.sectionGap)
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            page
        }
    }

    private var page: some View {
        ScrollView {
            // Header, banners and sections share one 24 pt rhythm. A Group passes its modifier
            // to each banner, so a banner is followed by 16 pt (VISUAL11 §3.3) and no banner
            // leaves no gap.
            VStack(alignment: .leading, spacing: PanelMetrics.sectionGap) {
                header
                    .panelTracksHeader(barBottom: barBottom, $titleUnderBar)
                Group { banner }
                    .padding(.bottom, PanelMetrics.bannerGap - PanelMetrics.sectionGap)
                content
            }
            .frame(maxWidth: Layout.readableWidth, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(.top, Space.xs)
            .padding(.bottom, Space.xxl)
        }
        .cuvenScreenMargins()
        .panelReportsBarBottom($barBottom)
        .background(CuvenColor.panelCanvas.ignoresSafeArea())
        .modifier(PanelInlineTitle(title: header.title, shown: titleUnderBar))
        .cuvenSoftScrollEdges(bottom: true)
    }
}

private struct PanelPageInlineKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    /// A `PanelPage` shown in place inside another screen (APP.md: one screen, folded rows).
    var panelPageInline: Bool {
        get { self[PanelPageInlineKey.self] }
        set { self[PanelPageInlineKey.self] = newValue }
    }
}

/// The navigation bar of a panel page: inline, its title hidden while the page's own header
/// shows it and faded in (`quick`) once that header has scrolled under the bar. The navigation
/// title still names the page for the back button and the app switcher.
struct PanelInlineTitle: ViewModifier {
    let title: String
    let shown: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        content
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(CuvenColor.panelText)
                        .opacity(shown ? 1 : 0)
                        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: shown)
                        .accessibilityHidden(!shown)
                }
            }
    }
}

extension View {
    /// Put on a scroll container: reports where its visible content starts on screen, the
    /// bottom of the navigation bar above it, in global coordinates.
    func panelReportsBarBottom(_ barBottom: Binding<CGFloat>) -> some View {
        onGeometryChange(for: CGFloat.self) { proxy in
            proxy.frame(in: .global).minY + proxy.safeAreaInsets.top
        } action: { value in
            barBottom.wrappedValue = value
        }
    }

    /// Put on a page header: reports whether it has scrolled under the navigation bar whose
    /// bottom is at `barBottom` (global coordinates).
    func panelTracksHeader(barBottom: CGFloat, _ underBar: Binding<Bool>) -> some View {
        onGeometryChange(for: CGFloat.self) { proxy in
            proxy.frame(in: .global).maxY
        } action: { maxY in
            underBar.wrappedValue = barBottom > 0 && maxY < barBottom + Space.xs
        }
    }
}

extension PanelPage where Banner == EmptyView {
    init(_ title: String, eyebrow: String? = nil, description: String? = nil,
         level: PanelPageHeader.Level = .sub, @ViewBuilder content: () -> Content) {
        self.init(title, eyebrow: eyebrow, description: description, level: level,
                  banner: { EmptyView() }, content: content)
    }
}

// MARK: - Header (R6)

/// Eyebrow, title and one-line description, on the card edge (R6).
struct PanelPageHeader: View {
    enum Level {
        /// A tab root: 28 pt title.
        case root
        /// A pushed page or a sheet: 22 pt title (VISUAL11 C12).
        case sub
    }

    let title: String
    private let eyebrow: String?
    private let description: String?
    private let level: Level

    init(_ title: String, eyebrow: String? = nil, description: String? = nil, level: Level = .sub) {
        self.title = title
        self.eyebrow = eyebrow
        self.description = description
        self.level = level
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let eyebrow, !eyebrow.isEmpty {
                PanelEyebrow(eyebrow)
                    .padding(.bottom, Space.xs)
            }
            Text(title)
                .font(level == .root ? .title.weight(.semibold) : .title2.weight(.semibold))
                .foregroundStyle(CuvenColor.panelText)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            if let description, !description.isEmpty {
                Text(description)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The small-caps line above a title (R6 「STACKS ASSIST · AGENT SETTINGS」): Latin runs are
/// uppercased and tracked 0.6; CJK is never tracked. VoiceOver reads the original spelling.
struct PanelEyebrow: View {
    private let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Self.styled(text)
            .font(.footnote.weight(.semibold))
            .foregroundStyle(CuvenColor.panelTextSecondary)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityLabel(text)
    }

    /// Latin (ASCII) runs uppercased and tracked; everything else as is.
    static func styled(_ text: String) -> Text {
        var result = Text(verbatim: "")
        var run = ""
        var runIsASCII = true
        func flush() {
            guard !run.isEmpty else { return }
            result = result + (runIsASCII ? Text(verbatim: run.uppercased()).tracking(0.6) : Text(verbatim: run))
            run = ""
        }
        for character in text {
            let ascii = character.isASCII
            if ascii != runIsASCII {
                flush()
                runIsASCII = ascii
            }
            run.append(character)
        }
        flush()
        return result
    }
}

// MARK: - Card

/// The white panel card: 22 pt continuous radius, a hairline, the soft light-mode shadow and
/// 16 pt padding. A card of rows (`.rows`) lets its rows bring their own vertical padding and
/// draws inset dividers between them (rows mark themselves with `panelRow()`); a card of free
/// content (`.content`) pads 16 all round.
struct PanelCard<Content: View>: View {
    enum Padding {
        case rows, content
    }

    private let padding: Padding
    private let content: Content

    init(_ padding: Padding = .rows, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .modifier(PanelRowSeparators())
        .padding(.horizontal, PanelMetrics.cardPadding)
        .padding(.vertical, padding == .rows ? PanelMetrics.cardRowsInset : PanelMetrics.cardPadding)
        .panelSurface(PanelRadius.cardShape)
    }
}

// MARK: - Sections

/// A small grey label above a card, on the card's text inset (ST3, ST9). A header for VoiceOver.
struct PanelSectionLabel<Trailing: View>: View {
    private let text: String
    private let trailing: Trailing

    init(_ text: String, @ViewBuilder trailing: () -> Trailing) {
        self.text = text
        self.trailing = trailing()
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Text(text)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 0)
            trailing
        }
        .padding(.horizontal, PanelMetrics.cardPadding)
    }
}

extension PanelSectionLabel where Trailing == EmptyView {
    init(_ text: String) {
        self.init(text) { EmptyView() }
    }
}

/// A label, its card (8 pt below) and an optional footnote (8 pt under the card).
struct PanelSection<Content: View>: View {
    private let label: String?
    private let footnote: String?
    private let content: Content

    init(_ label: String? = nil, footnote: String? = nil, @ViewBuilder content: () -> Content) {
        self.label = label
        self.footnote = footnote
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: PanelMetrics.labelToCard) {
            if let label {
                PanelSectionLabel(label)
            }
            content
            if let footnote, !footnote.isEmpty {
                PanelFootnote(footnote)
            }
        }
    }
}

/// A footnote under a card, on the card's text inset.
struct PanelFootnote: View {
    private let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.footnote)
            .foregroundStyle(CuvenColor.panelTextSecondary)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, PanelMetrics.cardPadding)
    }
}

// MARK: - Row dividers

private struct PanelRowInfo {
    let bounds: Anchor<CGRect>
    let leadingInset: CGFloat
}

private struct PanelRowsKey: PreferenceKey {
    static let defaultValue: [PanelRowInfo] = []
    static func reduce(value: inout [PanelRowInfo], nextValue: () -> [PanelRowInfo]) {
        value.append(contentsOf: nextValue())
    }
}

extension View {
    /// Marks a row of the enclosing `PanelCard`: the card draws a divider between it and the row
    /// above, from `leadingInset` (the row's text keyline; `PanelMetrics.textAfterIcon` after an
    /// icon column) to the row's trailing edge, which is 16 pt inside the card (ST3).
    func panelRow(leadingInset: CGFloat = 0) -> some View {
        anchorPreference(key: PanelRowsKey.self, value: .bounds) {
            [PanelRowInfo(bounds: $0, leadingInset: leadingInset)]
        }
    }
}

/// Draws the dividers between adjacent rows and stops the preference at the card.
private struct PanelRowSeparators: ViewModifier {
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        content
            .overlayPreferenceValue(PanelRowsKey.self) { rows in
                GeometryReader { proxy in
                    Self.path(rows.map { (proxy[$0.bounds], $0.leadingInset) })
                        .stroke(CuvenColor.panelHairline,
                                lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
                }
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
            .transformPreference(PanelRowsKey.self) { $0 = [] }
    }

    private static func path(_ rows: [(CGRect, CGFloat)]) -> Path {
        let sorted = rows.sorted { $0.0.minY < $1.0.minY }
        var path = Path()
        guard sorted.count > 1 else { return path }
        for index in 1..<sorted.count {
            let above = sorted[index - 1].0
            let (row, inset) = sorted[index]
            let gap = row.minY - above.maxY
            // Adjacent rows only, never overlapping ones (a disclosure that is opening).
            guard gap >= -0.5, gap <= Space.xl, row.height > 1, above.height > 1 else { continue }
            let y = (above.maxY + row.minY) / 2
            path.move(to: CGPoint(x: row.minX + inset, y: y))
            path.addLine(to: CGPoint(x: row.maxX, y: y))
        }
        return path
    }
}

// MARK: - Row press highlight

/// Rows inside a panel card: the row keeps its own colors and shows an immediate grey highlight,
/// edge to edge of the card, while pressed.
struct PanelRowButtonStyle: ButtonStyle {
    /// How far the highlight reaches past the label on each side: the card padding for a row whose
    /// label sits inside it, zero for a label that spans the card edge to edge.
    var bleed: CGFloat = PanelMetrics.cardPadding

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .contentShape(Rectangle())
            .background {
                Rectangle()
                    .fill(CuvenColor.panelInner.opacity(configuration.isPressed ? 1 : 0))
                    .padding(.horizontal, -bleed)
                    .transaction { $0.animation = nil }
            }
    }
}
