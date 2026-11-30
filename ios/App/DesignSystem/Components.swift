import SwiftUI

// Content components (DESIGN-UI §3.4). All solid: no glass on content.
//
// Card anatomy (Cloudflare LayerCard + Apple inset-grouped rows):
// - CuvenCard pads its body to the content keyline (K2, 20 pt) and draws an optional gray
//   header strip flush with the card's corners.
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
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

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
    @State private var hasRows = false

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

/// Solid content card: surface, Radius.card, hairline ring, e1, and the scroll depth cue.
/// With a header: a gray strip with the header in `.subheadline.weight(.medium)` secondary, the
/// accessory trailing (it wraps under the header when there is no room), a hairline under it.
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
        .cuvenSurface(Radius.cardShape)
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
        .padding(.vertical, Space.s)
        .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget, alignment: .leading)
        .background(CuvenColor.surfaceStrip)
        .overlay(alignment: .bottom) { Hairline() }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }

    private var titleText: some View {
        Text(title)
            .font(.subheadline.weight(.medium))
            .foregroundStyle(CuvenColor.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A collapsible strip at the bottom of a card ("详细信息 ⌄"), flush with the card's edges.
/// The content keeps its size and is revealed with a short drop and fade; the chevron flips.
struct CardFooterStrip<Label: View, Content: View>: View {
    @Binding private var isExpanded: Bool
    private let label: Label
    private let content: Content

    @Environment(\.cuvenCardBodyInsets) private var bodyInsets
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(CuvenColor.textSecondary)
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

/// A label above a card, on the content keyline (K2). Section labels are headers for VoiceOver.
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
/// and shows `reason` in caption tertiary.
private struct SettingRowText: View {
    let title: String
    let description: String?
    let badges: [Badge]
    let chip: ValueChip?
    let reason: String?
    @Environment(\.isEnabled) private var isEnabled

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
                    .cuvenFont(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 2)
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
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
                    titleText
                    ForEach(badges, id: \.self) { BadgeLabel($0) }
                }
                VStack(alignment: .leading, spacing: Space.xs) {
                    titleText.fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: Space.xs) {
                        ForEach(badges, id: \.self) { BadgeLabel($0) }
                    }
                }
            }
        }
    }
}

/// A setting row: text stack leading, control on the trailing keyline. At accessibility text
/// sizes the control moves below the text (same view identity, so toggles do not reset).
struct SettingRow<Control: View>: View {
    private let title: String
    private let description: String?
    private let badges: [Badge]
    private let chip: ValueChip?
    private let reason: String?
    private let control: Control

    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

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
            : AnyLayout(HStackLayout(alignment: .center, spacing: Space.m))
        layout {
            SettingRowText(title: title, description: description, badges: badges, chip: chip, reason: reason)
            control
                .accessibilityHint(!isEnabled ? (reason ?? "") : "")
        }
        .padding(.vertical, Layout.rowPaddingV)
        .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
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
        .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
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

    @Environment(\.isEnabled) private var isEnabled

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

/// A value chip under a row description (screenshot 1): gray, or red for 关 (`.off`).
struct ValueChip: View {
    enum Tone: Hashable { case neutral, off, accent, warning }

    private let text: String
    private let tone: Tone

    init(_ text: String, tone: Tone = .neutral) {
        self.text = text
        self.tone = tone
    }

    var body: some View {
        Text(text)
            .cuvenFont(.chip, color: foreground)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, Space.s - 2)
            .padding(.vertical, Space.xxs)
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

/// Renders a `Badge`.
struct BadgeLabel: View {
    private let badge: Badge

    init(_ badge: Badge) {
        self.badge = badge
    }

    var body: some View {
        let text = Text(badge.title)
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, Space.xs)
            .padding(.vertical, 2)
        switch badge.kind {
        case .recommended:
            text
                .cuvenFont(.pill, color: CuvenColor.neutralText)
                .background(CuvenColor.neutralBG, in: Capsule())
        case .beta:
            text
                .cuvenFont(.pill, color: CuvenColor.accentTintText)
                .overlay {
                    Capsule().strokeBorder(CuvenColor.accent, style: StrokeStyle(lineWidth: 1, dash: [3, 2]))
                }
        }
    }
}

/// A status pill: tinted capsule, a leading StatusGlyph (12 pt, scaled) or a 6 pt dot, and text.
/// Never color alone: there is always a glyph or dot plus text.
struct StatusPill: View {
    private let text: String
    private let tone: StatusTone
    private let glyph: GlyphState?
    private let glyphDelay: Double

    @ScaledMetric(relativeTo: .footnote) private var glyphSize: CGFloat = 12

    init(_ text: String, tone: StatusTone, glyph: GlyphState? = nil, glyphDelay: Double = 0) {
        self.text = text
        self.tone = tone
        self.glyph = glyph
        self.glyphDelay = glyphDelay
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 5) {
            Group {
                if let glyph {
                    StatusGlyph(glyph, size: min(glyphSize, 20), tint: tone.text, drawDelay: glyphDelay)
                } else {
                    Circle()
                        .fill(tone.solid)
                        .frame(width: 6, height: 6)
                        .accessibilityHidden(true)
                }
            }
            .cuvenCenterOnFirstLine(of: .footnote)
            Text(text)
                .cuvenFont(.pill, color: tone.text)
                .fixedSize(horizontal: false, vertical: true)
        }
        // Optical padding: less on the glyph side (the glyph's round caps carry their own air).
        .padding(.leading, Space.xs - 1)
        .padding(.trailing, Space.s - 2)
        .padding(.vertical, 3)
        .frame(minHeight: 22)
        .background(tone.background, in: Capsule())
        .accessibilityElement(children: .combine)
    }
}

/// A neutral capsule with a number (and an optional symbol).
struct CountPill: View {
    private let value: Int64
    private let systemImage: String?

    init(_ value: Int64, systemImage: String? = nil) {
        self.value = value
        self.systemImage = systemImage
    }

    var body: some View {
        HStack(spacing: Space.xxs) {
            if let systemImage {
                Image(systemName: systemImage)
                    .imageScale(.small)
                    .accessibilityHidden(true)
            }
            Text(value, format: .number)
                .cuvenNumeric(Double(value))
        }
        .cuvenFont(.pill, color: CuvenColor.neutralText)
        .padding(.leading, systemImage == nil ? Space.xs : Space.xs - 2)
        .padding(.trailing, Space.xs)
        .padding(.vertical, 3)
        .frame(minHeight: 22)
        .background(CuvenColor.neutralBG, in: Capsule())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(value, format: .number))
    }
}

// MARK: - Callout

/// An inline callout (banner): tone background, tone text, an icon on the first line and an
/// optional action under the text. Info uses tone `.accent`.
struct Callout: View {
    private let text: String
    private let tone: StatusTone
    private let systemImage: String?
    private let actionTitle: String?
    private let action: (() -> Void)?

    init(_ text: String, tone: StatusTone, systemImage: String? = nil, actionTitle: String? = nil,
         action: (() -> Void)? = nil) {
        self.text = text
        self.tone = tone
        self.systemImage = systemImage
        self.actionTitle = actionTitle
        self.action = action
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Image(systemName: systemImage ?? tone.symbol)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(tone.text)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Space.s) {
                Text(text)
                    .font(.subheadline)
                    .foregroundStyle(tone.text)
                    .fixedSize(horizontal: false, vertical: true)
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
        .padding(.vertical, Space.s + 2)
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

/// An empty-state or "add" slot: dashed borderStrong outline [6, 6], Radius.card, min height 120,
/// content centered.
struct DashedCard<Content: View>: View {
    private let content: Content
    @Environment(\.isEnabled) private var isEnabled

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
                .strokeBorder(CuvenColor.borderStrong, style: StrokeStyle(lineWidth: 1, dash: [6, 6]))
        }
        .contentShape(Radius.cardShape)
        .opacity(isEnabled ? 1 : 0.45)
    }
}

// MARK: - Key-value row

/// A spec-table row: key on the content keyline, value on the trailing keyline (tabular digits,
/// rolling numbers when `numericValue` is given), optional footnote under the value. When the
/// pair does not fit on one line the value goes under the key. Read as one element.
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
        .padding(.vertical, Space.s + 2)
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
            Text(value)
                .font(.body.weight(.medium))
                .foregroundStyle(CuvenColor.textPrimary)
                .multilineTextAlignment(alignment == .trailing ? .trailing : .leading)
                .cuvenNumeric(numericValue)
            if let footnote {
                Text(footnote)
                    .cuvenFont(.caption)
                    .multilineTextAlignment(alignment == .trailing ? .trailing : .leading)
            }
        }
    }
}

// MARK: - Icon well

/// A symbol in a sunken rounded square (server cards, empty states).
struct IconWell: View {
    private let systemImage: String
    private let size: CGFloat
    private let tint: Color

    init(_ systemImage: String, size: CGFloat = Keyline.iconWell, tint: Color = CuvenColor.textSecondary) {
        self.systemImage = systemImage
        self.size = size
        self.tint = tint
    }

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size * 0.5, weight: .medium))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(CuvenColor.sunken, in: RoundedRectangle(cornerRadius: Radius.icon, style: .continuous))
            .accessibilityHidden(true)
    }
}
