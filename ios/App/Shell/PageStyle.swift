import SwiftUI

// The visual language of 主屏幕 and 诊断与安全 (SPEC11 quality bar, VISUAL11 §1–§2): a light grey
// canvas, white cards with a 22 pt continuous corner, a hairline and a very soft shadow in light
// mode, grey inner panels, near-black primary pills, one blue accent. Flat cards: Liquid Glass
// stays with the system chrome.
//
// The tokens are the panel tokens of the 设置 redesign (`CuvenColor.panel*`, `PanelRadius`,
// `PanelMetrics` and `PanelMotion` in DesignSystem/Panels): these enums only give them the short
// names 主屏幕 and 诊断与安全 use, so the app has one set of values. The pills, strips, section
// labels and dividers below are thin wrappers over the Panel components, so every page draws them
// with the same metrics and on the same keyline as 设置.

/// VISUAL11 §1.5 colours (light, dark and both Increase Contrast values live in the panel tokens).
enum PageColor {
    static var canvas: Color { CuvenColor.panelCanvas }
    static var card: Color { CuvenColor.panelCard }
    /// Inner panels, grey pills, the segmented track.
    static var inner: Color { CuvenColor.panelInner }
    static var hairline: Color { CuvenColor.panelHairline }
    static var text: Color { CuvenColor.panelText }
    static var textSecondary: Color { CuvenColor.panelTextSecondary }
    static var textTertiary: Color { CuvenColor.panelTextTertiary }
    /// Primary pill fill and its label.
    static var primary: Color { CuvenColor.panelPrimary }
    static var onPrimary: Color { CuvenColor.panelOnPrimary }
    /// The one accent (VISUAL11 C6): checks, selected marks, the tint of system controls.
    static var accent: Color { CuvenColor.panelAccent }
    /// Accent text: links, counts, 「正在测速」.
    static var accentText: Color { CuvenColor.panelAccentText }
    /// The selected pill of a segmented control.
    static var segmentPill: Color { CuvenColor.panelSegmentPill }
    /// Attention strips (amber, VISUAL11 C8).
    static var warningTint: Color { CuvenColor.panelWarningTint }
    static var warningText: Color { CuvenColor.panelWarningText }
    /// A floating toast (dark capsule) and its secondary pill.
    static var float: Color { CuvenColor.panelFloat }
    static var onFloat: Color { CuvenColor.panelOnFloat }
}

/// VISUAL11 §1.3 radii (all continuous).
enum PageRadius {
    static var card: CGFloat { PanelRadius.card }
    static var inner: CGFloat { PanelRadius.inner }
    static var strip: CGFloat { PanelRadius.strip }
    static var nestedRow: CGFloat { PanelRadius.nestedRow }
    static var letterTile: CGFloat { PanelRadius.letterTile }
    static var tag: CGFloat { PanelRadius.tag }

    static var cardShape: RoundedRectangle { PanelRadius.cardShape }
    static var innerShape: RoundedRectangle { PanelRadius.innerShape }
    static var stripShape: RoundedRectangle { PanelRadius.stripShape }
}

/// VISUAL11 §1.2 spacing on the existing `Space` scale.
enum PageMetrics {
    static var cardPadding: CGFloat { PanelMetrics.cardPadding }
    /// The speed test card is airier (F1).
    static let speedCardPadding: CGFloat = Space.l
    /// Hero → next block.
    static let blockGap: CGFloat = Space.xxl
    static var cardGap: CGFloat { PanelMetrics.cardGap }
    static var labelToCard: CGFloat { PanelMetrics.labelToCard }
    static var sectionGap: CGFloat { PanelMetrics.sectionGap }
    static var rowMinHeight: CGFloat { PanelMetrics.rowMinHeight }
    static var rowPadding: CGFloat { PanelMetrics.rowPaddingSingle }
    static let avatar: CGFloat = 44
    static var letterTile: CGFloat { PanelMetrics.letterTile }
    static var pillHeight: CGFloat { PanelMetrics.largePillHeight }
    static var smallPillHeight: CGFloat { PanelMetrics.pillHeight }
}

/// VISUAL11 §2 motion (`PanelMotion`): the owner's own durations; `smooth` springs have no bounce.
enum PageMotion {
    static var press: Animation { PanelMotion.pressIn }
    /// The changed glyphs of a number cross-fade.
    static var tick: Animation { PanelMotion.tick }
    static var quick: Animation { PanelMotion.quick }
    static var grow: Animation { PanelMotion.grow }
    static var expand: Animation { PanelMotion.expand }
    /// The segmented pill slides; a knob glides home.
    static var glide: Animation { PanelMotion.glide }
    /// A floating toast comes and goes.
    static var float: Animation { PanelMotion.float }

    /// `animation`, or the universal 0.2 s fade under Reduce Motion.
    static func adaptive(_ animation: Animation, _ reduceMotion: Bool) -> Animation {
        PanelMotion.adaptive(animation, reduceMotion)
    }
}

// MARK: - Card

extension View {
    /// A white panel card: 22 pt continuous corners and a hairline; in light mode also the two
    /// very soft shadows of the references (VISUAL11 C5). Dark mode and Increase Contrast keep the
    /// hairline only.
    func pageCard(padding: CGFloat? = PageMetrics.cardPadding, stroke: Color? = nil) -> some View {
        modifier(PageCardModifier(padding: padding, stroke: stroke))
    }

    /// A grey inner panel (16 pt corners), no border, no shadow.
    func pageInner(padding: CGFloat = Space.m) -> some View {
        self.padding(padding)
            .background(PageColor.inner, in: PageRadius.innerShape)
    }
}

private struct PageCardModifier: ViewModifier {
    let padding: CGFloat?
    let stroke: Color?
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.displayScale) private var displayScale

    func body(content: Content) -> some View {
        let shape = PageRadius.cardShape
        let shadows = colorScheme == .light && contrast != .increased
        content
            .padding(padding ?? 0)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .background {
                shape
                    .fill(PageColor.card)
                    .shadow(color: .black.opacity(shadows ? 0.04 : 0), radius: 1.5, x: 0, y: 1)
                    .shadow(color: .black.opacity(shadows ? 0.04 : 0), radius: 12, x: 0, y: 6)
            }
            .overlay {
                shape.strokeBorder(stroke ?? PageColor.hairline,
                                   lineWidth: stroke == nil
                                       ? HairlineMetrics.width(displayScale: displayScale, contrast: contrast)
                                       : 1)
                    .allowsHitTesting(false)
            }
            .contentShape(shape)
    }
}

// MARK: - Pills

/// The panel pills (VISUAL11 §1.5, refs R1–R6): the near-black primary pill or the grey one of
/// `PanelButtonStyle`, at the height and width a page asks for. Labels use `PanelPillLabel`.
struct PagePillStyle: ButtonStyle {
    enum Kind {
        case primary, secondary
    }

    var kind: Kind = .primary
    var height: CGFloat = PageMetrics.pillHeight
    var fullWidth = true

    func makeBody(configuration: Configuration) -> some View {
        PanelButtonStyle(kind: kind == .primary ? .primary : .grey, height: height, fullWidth: fullWidth)
            .makeBody(configuration: configuration)
    }
}

/// A whole card as a button: a subtle press tint clipped to the card.
struct PageCardButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .overlay {
                PageRadius.cardShape
                    .fill(PageColor.text.opacity(configuration.isPressed ? 0.05 : 0))
                    .allowsHitTesting(false)
                    .transaction { $0.animation = nil }
            }
            .contentShape(PageRadius.cardShape)
    }
}

// MARK: - Small pieces

/// A small grey label above a card: `PanelSectionLabel`, on the card's text inset, with an
/// optional quiet trailing note.
struct PageSectionLabel: View {
    let title: String
    var trailing: String?

    init(_ title: String, trailing: String? = nil) {
        self.title = title
        self.trailing = trailing
    }

    var body: some View {
        PanelSectionLabel(title) {
            if let trailing {
                Text(trailing)
                    .font(.footnote)
                    .foregroundStyle(PageColor.textTertiary)
            }
        }
    }
}

/// An inline tint strip inside a card (VISUAL11 §3.1 callouts): `PanelStrip` with a leading
/// symbol, the text and an optional trailing action. 12 pt corners; never floating.
struct PageStrip: View {
    enum Tone {
        case warning, critical, accent, neutral
    }

    let text: String
    let tone: Tone
    let systemImage: String
    var actionTitle: String?
    var action: (() -> Void)?

    var body: some View {
        PanelStrip(text, tone: panelTone, systemImage: systemImage,
                   actionTitle: action == nil ? nil : actionTitle, action: action)
    }

    private var panelTone: PanelStrip.Tone {
        switch tone {
        case .warning: .warning
        case .critical: .critical
        case .accent: .accent
        case .neutral: .neutral
        }
    }
}

/// A key/value row: secondary label left, a monospaced value right, 44 pt (VISUAL11 §3.2 监控).
struct PageValueRow: View {
    let key: String
    let value: String
    var footnote: String?

    init(_ key: String, value: String, footnote: String? = nil) {
        self.key = key
        self.value = value
        self.footnote = footnote
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xxs) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: Space.m) {
                    keyText
                    Spacer(minLength: Space.s)
                    valueText
                        .multilineTextAlignment(.trailing)
                }
                VStack(alignment: .leading, spacing: Space.xxs) {
                    keyText
                    valueText
                }
            }
            if let footnote {
                Text(footnote)
                    .font(.footnote)
                    .foregroundStyle(PageColor.textTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, Space.s)
        .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var keyText: some View {
        Text(key)
            .font(.subheadline)
            .foregroundStyle(PageColor.textSecondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var valueText: some View {
        Text(value)
            .font(.subheadline.monospacedDigit())
            .foregroundStyle(PageColor.text)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A 1 px divider (`PanelDivider`) inset from the leading text keyline.
struct PageDivider: View {
    var leading: CGFloat = 0

    var body: some View {
        PanelDivider()
            .padding(.leading, leading)
    }
}
