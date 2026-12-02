import SwiftUI

// Content components (DESIGN-UI §3.4). All solid: no glass on content.
//
// Card anatomy (Cloudflare LayerCard + Apple inset-grouped rows):
// - CuvenCard pads its body to the content keyline (K2, 16 pt) and draws an optional gray
//   header strip flush with the card's corners. Radius 20, a hairline ring, no shadow.
// - List rows (SettingRow and its helpers, KeyValueRow, ProtectionChecklist rows) mark
//   themselves as card rows: they carry their own vertical padding, the card then drops its
//   vertical body padding, and the card draws inset hairlines between adjacent rows (starting at
//   the row's text keyline). Do not put Divider() between rows.
// - CardFooterStrip bleeds to the card's edges at the bottom of the body.

// MARK: - Card rows

/// One row's bounds and the leading inset of the separator above it.
struct CuvenRowInfo {
    let bounds: Anchor<CGRect>
    let separatorInset: CGFloat
}

private struct CuvenRowsKey: PreferenceKey {
    static let defaultValue: [CuvenRowInfo] = []
    static func reduce(value: inout [CuvenRowInfo], nextValue: () -> [CuvenRowInfo]) {
        value.append(contentsOf: nextValue())
    }
}

private struct CuvenHasRowsKey: PreferenceKey {
    static let defaultValue = false
    static func reduce(value: inout Bool, nextValue: () -> Bool) {
        value = value || nextValue()
    }
}

private struct CardBodyInsetsKey: EnvironmentKey {
    static let defaultValue: EdgeInsets? = nil
}

extension EnvironmentValues {
    /// The padding of the enclosing card body, so a footer strip can bleed to the card's edges.
    var cuvenCardBodyInsets: EdgeInsets? {
        get { self[CardBodyInsetsKey.self] }
        set { self[CardBodyInsetsKey.self] = newValue }
    }
}

extension View {
    /// Marks this view as a list row of the enclosing card (or footer strip): the container draws
    /// an inset hairline between it and an adjacent row. `separatorInset` is measured from the
    /// row's leading edge (use `Keyline.textAfterIcon` for rows with an icon column).
    func cuvenCardRow(separatorInset: CGFloat = 0) -> some View {
        anchorPreference(key: CuvenRowsKey.self, value: .bounds) {
            [CuvenRowInfo(bounds: $0, separatorInset: separatorInset)]
        }
        .preference(key: CuvenHasRowsKey.self, value: true)
    }
}

/// Draws hairlines between adjacent rows of the content and stops the row preference there.
private struct RowSeparators: ViewModifier {
    @Environment(\.displayScale) var displayScale
    @Environment(\.colorSchemeContrast) var contrast

    func body(content: Content) -> some View {
        content
            .overlayPreferenceValue(CuvenRowsKey.self) { rows in
                GeometryReader { proxy in
                    separators(rows.map { (proxy[$0.bounds], $0.separatorInset) })
                        .stroke(CuvenColor.hairline,
                                lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
                }
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
            .transformPreference(CuvenRowsKey.self) { $0 = [] }
    }

    private func separators(_ rows: [(CGRect, CGFloat)]) -> Path {
        let sorted = rows.sorted { $0.0.minY < $1.0.minY }
        var path = Path()
        guard sorted.count > 1 else { return path }
        for index in 1..<sorted.count {
            let above = sorted[index - 1].0
            let (row, inset) = sorted[index]
            let gap = row.minY - above.maxY
            // Adjacent rows only (a gap of up to 24 pt, e.g. a VStack spacing), never overlapping.
            guard gap >= -0.5, gap <= 24 else { continue }
            let y = (above.maxY + row.minY) / 2
            path.move(to: CGPoint(x: row.minX + inset, y: y))
            path.addLine(to: CGPoint(x: row.maxX, y: y))
        }
        return path
    }
}

/// Body container shared by cards and footer strips: separators between rows, and vertical
/// padding that rows supply themselves.
private struct RowAwareBody: ViewModifier {
    let horizontal: CGFloat
    let vertical: CGFloat
    let rowsVertical: CGFloat
    @State var hasRows = false

    func body(content: Content) -> some View {
        let insets = EdgeInsets(top: hasRows ? rowsVertical : vertical, leading: horizontal,
                                bottom: hasRows ? rowsVertical : vertical, trailing: horizontal)
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .modifier(RowSeparators())
            .padding(insets)
            .environment(\.cuvenCardBodyInsets, insets)
            .onPreferenceChange(CuvenHasRowsKey.self) { value in
                MainActor.assumeIsolated { hasRows = value }
            }
            .transformPreference(CuvenHasRowsKey.self) { $0 = false }
    }
}

// MARK: - Card

/// Solid content card in the panel language of the three pages (SPEC11, VISUAL11 §1): the panel
/// card surface (22 pt continuous radius, hairline, the soft light-mode shadow) and the scroll
/// depth cue. With a header: the card title in `.headline` on K2, the accessory trailing on K4 (it
/// wraps under the header when there is no room); no strip, no divider (R1, R4).
struct CuvenCard<Content: View, Accessory: View>: View {
    private let header: String?
    private let accessory: Accessory
    private let content: Content

    init(_ header: String? = nil, @ViewBuilder accessory: () -> Accessory,
         @ViewBuilder content: () -> Content) {
        self.header = header
        self.accessory = accessory()
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let header {
                CardHeaderStrip(title: header, accessory: accessory)
            }
            VStack(alignment: .leading, spacing: 0) {
                content
            }
            .modifier(RowAwareBody(horizontal: Layout.cardPaddingH, vertical: Layout.cardPaddingV,
                                   rowsVertical: Space.xxs))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelSurface(PanelRadius.cardShape)
        .cuvenScrollDepth()
    }
}

extension CuvenCard where Accessory == EmptyView {
    init(_ header: String? = nil, @ViewBuilder content: () -> Content) {
        self.init(header, accessory: { EmptyView() }, content: content)
    }
}

private struct CardHeaderStrip<Accessory: View>: View {
    let title: String
    let accessory: Accessory

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: Space.s) {
                titleText
                Spacer(minLength: Space.xs)
                accessory
            }
            VStack(alignment: .leading, spacing: Space.xs) {
                titleText
                accessory
            }
        }
        .padding(.horizontal, Layout.cardPaddingH)
        .padding(.top, Space.m)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }

    private var titleText: some View {
        Text(title)
            .font(.headline)
            .foregroundStyle(CuvenColor.panelText)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A collapsible strip at the bottom of a card ("详细信息 ⌄"), flush with the card's edges.
/// The content keeps its size and is revealed with a short drop and fade; the chevron flips.
struct CardFooterStrip<Label: View, Content: View>: View {
    @Binding private var isExpanded: Bool
    private let label: Label
    private let content: Content

    @Environment(\.cuvenCardBodyInsets) var bodyInsets
    @Environment(\.accessibilityReduceMotion) var reduceMotion

    init(isExpanded: Binding<Bool>, @ViewBuilder label: () -> Label, @ViewBuilder content: () -> Content) {
        _isExpanded = isExpanded
        self.label = label()
        self.content = content()
    }

    var body: some View {
        let insets = bodyInsets ?? EdgeInsets()
        VStack(alignment: .leading, spacing: 0) {
            Hairline()
            Button {
                withAnimation(reduceMotion ? nil : Motion.standard) { isExpanded.toggle() }
            } label: {
                HStack(spacing: Space.s) {
                    label
                        .cuvenFont(.stripLabel)
                    Spacer(minLength: Space.xs)
                    CuvenChevron(direction: .down, expanded: isExpanded)
                        .animation(reduceMotion ? nil : Motion.snappy, value: isExpanded)
                }
                .padding(.horizontal, Layout.cardPaddingH)
                .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(StripButtonStyle())
            .accessibilityValue(isExpanded ? "已展开" : "已收起")

            if isExpanded {
                VStack(alignment: .leading, spacing: 0) {
                    content
                }
                .modifier(RowAwareBody(horizontal: Layout.cardPaddingH, vertical: Space.m, rowsVertical: 0))
                .transition(Motion.disclosure(reduceMotion))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(CuvenColor.surfaceStrip)
        .clipped()
        .padding(.leading, -insets.leading)
        .padding(.trailing, -insets.trailing)
        .padding(.bottom, -insets.bottom)
    }
}

private struct StripButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(CuvenColor.sunken.opacity(configuration.isPressed ? 1 : 0))
    }
}

// MARK: - Section label

/// A label above a card, on the card's text keyline (K2 = card edge + 16), not on the card edge.
/// `.subheadline` medium, secondary, no tracking. Section labels are headers for VoiceOver.
struct SectionLabel: View {
    private let text: String
    private let trailing: AnyView?

    init(_ text: String, trailing: AnyView? = nil) {
        self.text = text
        self.trailing = trailing
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Text(text)
                .cuvenFont(.sectionLabel)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            if let trailing {
                trailing
            }
        }
        .padding(.horizontal, Keyline.content)
    }
}

/// A section: an optional label, `Layout.labelToCard` above its content (usually a CuvenCard).
struct CardSection<Content: View>: View {
    private let label: String?
    private let trailing: AnyView?
    private let content: Content

    init(_ label: String? = nil, trailing: AnyView? = nil, @ViewBuilder content: () -> Content) {
        self.label = label
        self.trailing = trailing
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Layout.labelToCard) {
            if let label {
                SectionLabel(label, trailing: trailing)
            }
            content
        }
    }
}

// MARK: - Setting rows

/// The text stack of a setting row: bold title (badges after it), gray description, optional
/// value chip, and the disabled reason. A disabled row dims title, description and chip to 45 %
/// and shows `reason` in the reason style (footnote, secondary, full opacity); the control
/// carries it as its VoiceOver hint.
private struct SettingRowText: View {
    let title: String
    let description: String?
    let badges: [Badge]
    let chip: ValueChip?
    let reason: String?
    @Environment(\.isEnabled) var isEnabled

    var body: some View {
        VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
            VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                titleLine
                if let description, !description.isEmpty {
                    Text(description)
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let chip {
                    chip.padding(.top, Layout.chipTopGap - Layout.rowTextSpacing)
                }
            }
            .opacity(isEnabled ? 1 : 0.45)
            if !isEnabled, let reason, !reason.isEmpty {
                Text(reason)
                    .cuvenFont(.reason)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, Space.hair)
            }
        }
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private var titleLine: some View {
        let titleText = Text(title)
            .cuvenFont(.rowTitle)
            .foregroundStyle(CuvenColor.textPrimary)
        if badges.isEmpty {
            titleText.fixedSize(horizontal: false, vertical: true)
        } else {
            // Badges follow the title 6 pt after it, cap-centered on the title's line.
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: BadgeLabel.gap) {
                    titleText
                    ForEach(badges, id: \.self) { BadgeLabel($0).cuvenCenterOnFirstLine(of: .body) }
                }
                VStack(alignment: .leading, spacing: Space.xs) {
                    titleText.fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: BadgeLabel.gap) {
                        ForEach(badges, id: \.self) { BadgeLabel($0) }
                    }
                }
            }
        }
    }
}

/// A setting row: text stack leading on K2, the control on the trailing keyline (K4), centered
/// on the text block (GUIDELINES-UI §3.5). At accessibility text sizes the control moves below
/// the text, leading on K2 (same view identity, so toggles do not reset).
struct SettingRow<Control: View>: View {
    private let title: String
    private let description: String?
    private let badges: [Badge]
    private let chip: ValueChip?
    private let reason: String?
    private let control: Control

    @Environment(\.isEnabled) var isEnabled
    @Environment(\.dynamicTypeSize) var dynamicTypeSize

    init(_ title: String, description: String? = nil, badges: [Badge] = [], chip: ValueChip? = nil,
         reason: String? = nil, @ViewBuilder control: () -> Control) {
        self.title = title
        self.description = description
        self.badges = badges
        self.chip = chip
        self.reason = reason
        self.control = control()
    }

    var body: some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.s))
            : AnyLayout(HStackLayout(alignment: .center, spacing: Layout.controlGap))
        layout {
            SettingRowText(title: title, description: description, badges: badges, chip: chip, reason: reason)
            control
                .accessibilityHint(!isEnabled ? (reason ?? "") : "")
        }
        .padding(.vertical, Layout.rowPaddingV)
        .frame(maxWidth: .infinity, minHeight: Layout.rowMinHeight, alignment: .leading)
        .cuvenCardRow()
    }
}

extension SettingRow where Control == EmptyView {
    /// A row without a trailing control (for example 版本 with its chip).
    init(_ title: String, description: String? = nil, badges: [Badge] = [], chip: ValueChip? = nil,
         reason: String? = nil) {
        self.init(title, description: description, badges: badges, chip: chip, reason: reason) { EmptyView() }
    }
}

/// A toggle row: one Toggle whose label is the text stack, so VoiceOver reads the title,
/// description, reason and state together.
struct SettingToggleRow: View {
    private let title: String
    private let description: String?
    private let badges: [Badge]
    private let chip: ValueChip?
    private let isOn: Binding<Bool>
    private let reason: String?

    init(_ title: String, description: String? = nil, badges: [Badge] = [], chip: ValueChip? = nil,
         isOn: Binding<Bool>, reason: String? = nil) {
        self.title = title
        self.description = description
        self.badges = badges
        self.chip = chip
        self.isOn = isOn
        self.reason = reason
    }

    init(title: String, description: String? = nil, badges: [Badge] = [], chip: ValueChip? = nil,
         isOn: Binding<Bool>, reason: String? = nil) {
        self.init(title, description: description, badges: badges, chip: chip, isOn: isOn, reason: reason)
    }

    var body: some View {
        Toggle(isOn: isOn) {
            SettingRowText(title: title, description: description, badges: badges, chip: chip, reason: reason)
        }
        .toggleStyle(.switch)
        .tint(CuvenColor.accent)
        .padding(.vertical, Layout.rowPaddingV)
        .frame(maxWidth: .infinity, minHeight: Layout.rowMinHeight, alignment: .leading)
        .cuvenCardRow()
    }
}

/// A navigation row: `NavigationLink(value:)` with the row as its label and a chevron on the
/// trailing keyline. The whole row highlights while pressed; the label keeps its own colors.
struct SettingLinkRow<Route: Hashable>: View {
    private let title: String
    private let description: String?
    private let badges: [Badge]
    private let chip: ValueChip?
    private let value: Route
    private let reason: String?

    @Environment(\.isEnabled) var isEnabled

    init(_ title: String, description: String? = nil, badges: [Badge] = [], chip: ValueChip? = nil,
         value: Route, reason: String? = nil) {
        self.title = title
        self.description = description
        self.badges = badges
        self.chip = chip
        self.value = value
        self.reason = reason
    }

    init(title: String, description: String? = nil, badges: [Badge] = [], chip: ValueChip? = nil,
         value: Route, reason: String? = nil) {
        self.init(title, description: description, badges: badges, chip: chip, value: value, reason: reason)
    }

    var body: some View {
        NavigationLink(value: value) {
            SettingRow(title, description: description, badges: badges, chip: chip, reason: reason) {
                CuvenChevron()
            }
        }
        .buttonStyle(CuvenRowButtonStyle())
        .accessibilityHint(!isEnabled ? (reason ?? "") : "")
    }
}

// MARK: - Chips, badges, pills

/// A value chip under a row description (screenshot 1): gray, or red for 关 (`.off`). 28 pt
/// (a 20 pt line + 2 × 4), 10 pt sides, leading edge on K2. Symmetric vertical padding keeps the
/// text cap-centered; a single-character chip (「关」) is never narrower than it is tall.
struct ValueChip: View {
    enum Tone: Hashable { case neutral, off, accent, warning }

    /// The chip's side padding; 2 pt less on a side where a symbol leads (GUIDELINES-UI §3.2).
    static let sidePadding: CGFloat = 10

    private let text: String
    private let tone: Tone

    @ScaledMetric(relativeTo: .subheadline) private var height: CGFloat = 28

    init(_ text: String, tone: Tone = .neutral) {
        self.text = text
        self.tone = tone
    }

    var body: some View {
        Text(text)
            .cuvenFont(.chip, color: foreground)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, Self.sidePadding)
            .padding(.vertical, Space.xxs)
            .frame(minWidth: height)
            .background(background, in: Capsule())
    }

    private var foreground: Color {
        switch tone {
        case .neutral: CuvenColor.neutralText
        case .off: CuvenColor.criticalText
        case .accent: CuvenColor.accentTintText
        case .warning: CuvenColor.warningText
        }
    }

    private var background: Color {
        switch tone {
        case .neutral: CuvenColor.neutralBG
        case .off: CuvenColor.criticalBG
        case .accent: CuvenColor.accentTint
        case .warning: CuvenColor.warningBG
        }
    }
}

/// A badge after a row title: 推荐 (quiet gray) or 实验性 (dashed accent outline).
struct Badge: Hashable {
    enum Kind: Hashable { case recommended, beta }
    let kind: Kind

    static let recommended = Badge(kind: .recommended)
    static let beta = Badge(kind: .beta)

    var title: String {
        switch kind {
        case .recommended: "推荐"
        case .beta: "实验性"
        }
    }
}

/// Renders a `Badge`: a 20 pt capsule (a 16 pt caption line + 2 × 2), 6 pt sides. 推荐 is a
/// quiet gray fill; 实验性 is transparent with a 1 pt dashed accent ring [4, 3] (Kumo Beta).
struct BadgeLabel: View {
    /// The gap between a title and its badge.
    static let gap: CGFloat = 6

    private let badge: Badge

    init(_ badge: Badge) {
        self.badge = badge
    }

    var body: some View {
        let text = Text(badge.title)
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, 6)
            .padding(.vertical, Space.hair)
        switch badge.kind {
        case .recommended:
            text
                .cuvenFont(.badge, color: CuvenColor.neutralText)
                .background(CuvenColor.neutralBG, in: Capsule())
        case .beta:
            text
                .cuvenFont(.badge, color: CuvenColor.accentTintText)
                .overlay {
                    Capsule().strokeBorder(CuvenColor.accent, style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
                }
        }
    }
}

/// A status pill (GUIDELINES-UI §2.3), 24 pt tall, never color alone: a glyph or dot plus text.
/// - `.dot` (states: 已连接, 重连中, 未连接 …): transparent with a hairline ring, primary text, a
///   6 pt dot or 12 pt StatusGlyph in the status color (Kumo dot pill).
/// - `.tinted` (levels, e.g. 关闭 / 平衡 / 强, 后量子 / TLS 1.3): the tone's tint and text color.
/// Sides are 8 pt, 6 on the side a dot or glyph leads (its round ink carries its own air); the
/// vertical padding is symmetric so the text is cap-centered. Under Differentiate Without Color
/// the dot becomes a StatusGlyph shape. Place it trailing on K4, centered on the title's first
/// line (`cuvenCenterOnFirstLine(of:)`).
struct StatusPill: View {
    enum Appearance: Hashable { case dot, tinted }

    private let text: String
    private let tone: StatusTone
    private let glyph: GlyphState?
    private let glyphDelay: Double
    private let appearance: Appearance

    @ScaledMetric(relativeTo: .footnote) private var glyphSize: CGFloat = 12
    @ScaledMetric(relativeTo: .footnote) private var height: CGFloat = 24
    @Environment(\.accessibilityDifferentiateWithoutColor) private var differentiateWithoutColor
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

    init(_ text: String, tone: StatusTone, glyph: GlyphState? = nil, glyphDelay: Double = 0,
         appearance: Appearance = .dot) {
        self.text = text
        self.tone = tone
        self.glyph = glyph
        self.glyphDelay = glyphDelay
        self.appearance = appearance
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Group {
                if let shape = glyph ?? (differentiateWithoutColor ? tone.shapeGlyph : nil) {
                    StatusGlyph(shape, size: min(glyphSize, 20), tint: markColor, drawDelay: glyphDelay)
                } else {
                    Circle()
                        .fill(tone.solid)
                        .frame(width: 6, height: 6)
                        .accessibilityHidden(true)
                }
            }
            .cuvenCenterOnFirstLine(of: .footnote)
            Text(text)
                .cuvenFont(.pill, color: appearance == .dot ? CuvenColor.textPrimary : tone.text)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.leading, 6)
        .padding(.trailing, Space.xs)
        .padding(.vertical, 3)
        .frame(minHeight: height)
        .background {
            if appearance == .tinted {
                Capsule().fill(tone.background)
            }
        }
        .overlay {
            if appearance == .dot {
                Capsule().strokeBorder(CuvenColor.hairline,
                                       lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
            }
        }
        .accessibilityElement(children: .combine)
    }

    /// Glyph ink: the status color on a transparent pill, the tone's text color on its tint.
    private var markColor: Color {
        appearance == .dot ? tone.solid : tone.text
    }
}

/// A neutral capsule with a number (and an optional symbol): 24 pt, never narrower than tall.
struct CountPill: View {
    private let value: Int64
    private let systemImage: String?

    @ScaledMetric(relativeTo: .footnote) private var height: CGFloat = 24

    init(_ value: Int64, systemImage: String? = nil) {
        self.value = value
        self.systemImage = systemImage
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xxs) {
            if let systemImage {
                Image(systemName: systemImage)
                    .imageScale(.small)
                    .accessibilityHidden(true)
            }
            TickText(value.formatted(.number))
        }
        .cuvenFont(.pill, color: CuvenColor.neutralText)
        .padding(.leading, systemImage == nil ? Space.xs : 6)
        .padding(.trailing, Space.xs)
        .padding(.vertical, 3)
        .frame(minWidth: height, minHeight: height)
        .background(CuvenColor.neutralBG, in: Capsule())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(value, format: .number))
    }
}

// MARK: - Callout

/// An inline callout (banner): tone background, tone text, an icon on the first line, an optional
/// detail line under the text (`.reason`, 4 pt below) and an optional action under both. Info
/// uses tone `.accent`. 12 pt radius (the nested minimum, so it is concentric when placed 16 pt
/// inside a card), 16 pt sides, 12 pt top and bottom; the icon sits in a 20 pt frame on the
/// callout's own K2 with its optical offset, the text 8 pt after it.
struct Callout: View {
    private let text: String
    private let tone: StatusTone
    private let detail: String?
    private let systemImage: String?
    private let actionTitle: String?
    private let action: (() -> Void)?

    @ScaledMetric(relativeTo: .subheadline) private var iconFrame: CGFloat = 20
    @ScaledMetric(relativeTo: .subheadline) private var symbolSize: CGFloat = 15

    init(_ text: String, tone: StatusTone, detail: String? = nil, systemImage: String? = nil,
         actionTitle: String? = nil, action: (() -> Void)? = nil) {
        self.text = text
        self.tone = tone
        self.detail = detail
        self.systemImage = systemImage
        self.actionTitle = actionTitle
        self.action = action
    }

    var body: some View {
        let symbol = systemImage ?? tone.symbol
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            Image(systemName: symbol)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(tone.text)
                .frame(width: iconFrame)
                .cuvenOpticalOffset(symbol, size: symbolSize)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Space.s) {
                VStack(alignment: .leading, spacing: Space.xxs) {
                    Text(text)
                        .font(.subheadline)
                        .foregroundStyle(tone.text)
                        .fixedSize(horizontal: false, vertical: true)
                    if let detail {
                        Text(detail)
                            .cuvenFont(.reason)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if let actionTitle, let action {
                    Button(action: action) {
                        Text(actionTitle)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(tone.text)
                            .padding(.horizontal, Space.m - 2)
                            .padding(.vertical, 6)
                            .background(tone.text.opacity(0.12), in: Capsule())
                            .contentShape(Capsule())
                    }
                    .buttonStyle(CalloutButtonStyle())
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Space.m)
        .padding(.vertical, Space.s)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tone.background, in: Radius.calloutShape)
        .accessibilityElement(children: .contain)
    }
}

private struct CalloutButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.6 : 1)
            .frame(minHeight: Layout.minTapTarget)
    }
}

// MARK: - Dashed card

/// An empty-state or "add" slot: dashed borderStrong outline [6, 4], Radius.card, min height 120,
/// 24 pt padding, content centered (the only centered card).
struct DashedCard<Content: View>: View {
    private let content: Content
    @Environment(\.isEnabled) var isEnabled

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        VStack(spacing: Space.s) {
            content
        }
        .multilineTextAlignment(.center)
        .padding(Space.xl)
        .frame(maxWidth: .infinity, minHeight: 120)
        .background {
            Radius.cardShape
                .strokeBorder(CuvenColor.borderStrong, style: StrokeStyle(lineWidth: 1, dash: [6, 4]))
        }
        .contentShape(Radius.cardShape)
        .opacity(isEnabled ? 1 : 0.45)
    }
}

// MARK: - Key-value row

/// A spec-table row: key on the content keyline (K2), value right-aligned on the trailing keyline
/// (K4) with tabular digits (only the changed glyphs cross-fade when `numericValue` is given), optional footnote
/// under the value. Min 44 pt, 12 pt top and bottom. When the pair does not fit on one line the
/// value goes under the key, both on K2. Read as one element.
struct KeyValueRow: View {
    private let key: String
    private let value: String
    private let footnote: String?
    private let numericValue: Double?

    init(_ key: String, value: String, footnote: String? = nil, numericValue: Double? = nil) {
        self.key = key
        self.value = value
        self.footnote = footnote
        self.numericValue = numericValue
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: Space.m) {
                keyText
                Spacer(minLength: Space.s)
                valueStack(.trailing)
            }
            VStack(alignment: .leading, spacing: Space.xxs) {
                keyText
                valueStack(.leading)
            }
        }
        .padding(.vertical, Layout.compactRowPaddingV)
        .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget, alignment: .leading)
        .accessibilityElement(children: .combine)
        .cuvenCardRow()
    }

    private var keyText: some View {
        Text(key)
            .font(.subheadline)
            .foregroundStyle(CuvenColor.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func valueStack(_ alignment: HorizontalAlignment) -> some View {
        VStack(alignment: alignment, spacing: 2) {
            // A live number ticks only its changed glyphs; other values wrap as text.
            if numericValue != nil {
                TickValue(value)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.textPrimary)
            } else {
                Text(value)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.textPrimary)
                    .multilineTextAlignment(alignment == .trailing ? .trailing : .leading)
            }
            if let footnote {
                Text(footnote)
                    .cuvenFont(.caption)
                    .multilineTextAlignment(alignment == .trailing ? .trailing : .leading)
            }
        }
    }
}
