import SwiftUI

// The visual language of 主屏幕 and 诊断与安全 (SPEC11 quality bar, VISUAL11 §1–§2): a light grey
// canvas, white cards with a 22 pt continuous corner, a hairline and a very soft shadow in light
// mode, grey inner panels, near-black primary pills, one blue accent. Flat cards: Liquid Glass
// stays with the system chrome.
//
// The colours are VISUAL11 §1.5's, with the same values as the panel tokens of the 设置 redesign
// (`CuvenColor.panel*` in DesignSystem/Panels), so once both are in one tree these can alias them.

/// VISUAL11 §1.5 colours: light, dark, light with Increase Contrast, dark with Increase Contrast.
enum PageColor {
    static let canvas = CuvenColor.dynamic(0xF4F4F4, 0x000000, 0xEDEDEF, 0x000000)
    static let card = CuvenColor.dynamic(0xFFFFFF, 0x1C1C1E, 0xFFFFFF, 0x1C1C1E)
    /// Inner panels, grey pills, the segmented track.
    static let inner = CuvenColor.dynamic(0xF1F1F3, 0x2C2C2E, 0xE6E6E9, 0x3A3A3C)
    static let hairline = CuvenColor.dynamic(0xE5E5E7, 0x333335, 0xB9BBC0, 0x5A5A5F)
    static let text = CuvenColor.dynamic(0x151517, 0xF2F2F4, 0x000000, 0xFFFFFF)
    static let textSecondary = CuvenColor.dynamic(0x55545A, 0xA6A6AD, 0x3A393F, 0xC9C9CF)
    static let textTertiary = CuvenColor.dynamic(0x6A6970, 0x98989F, 0x4A4950, 0xB5B5BB)
    /// Primary pill fill and its label.
    static let primary = CuvenColor.dynamic(0x2B2A2F, 0xF2F2F4, 0x000000, 0xFFFFFF)
    static let onPrimary = CuvenColor.dynamic(0xFFFFFF, 0x151517, 0xFFFFFF, 0x000000)
    /// The one accent (VISUAL11 C6): checks, selected marks, the tint of system controls.
    static let accent = CuvenColor.dynamic(0x3769DE, 0x4C82F7, 0x2A56C0, 0x6E9BFA)
    /// Accent text: links, counts, 「正在测速」.
    static let accentText = CuvenColor.dynamic(0x2A63D3, 0x7FA7FA, 0x1D4DAE, 0xA3C1FC)
    /// The selected pill of a segmented control.
    static let segmentPill = CuvenColor.dynamic(0xFFFFFF, 0x636366, 0xFFFFFF, 0x7C7C80)
    /// Attention strips (amber, VISUAL11 C8).
    static let warningTint = CuvenColor.dynamic(0xF7F0E1, 0x33270F, 0xF0E4CB, 0x3D2F13)
    static let warningText = CuvenColor.dynamic(0x7F5E1E, 0xF2C46B, 0x664A14, 0xF8D58F)
    /// A floating toast (dark capsule) and its secondary pill.
    static let float = CuvenColor.dynamic(0x2B2A2F, 0x3A3A3C, 0x000000, 0x48484A)
    static let onFloat = CuvenColor.dynamic(0xFFFFFF, 0xF2F2F4, 0xFFFFFF, 0xFFFFFF)
}

/// VISUAL11 §1.3 radii (all continuous).
enum PageRadius {
    static let card: CGFloat = 22
    static let inner: CGFloat = 16
    static let strip: CGFloat = 12
    static let nestedRow: CGFloat = 10
    static let letterTile: CGFloat = 8
    static let tag: CGFloat = 7

    static var cardShape: RoundedRectangle { RoundedRectangle(cornerRadius: card, style: .continuous) }
    static var innerShape: RoundedRectangle { RoundedRectangle(cornerRadius: inner, style: .continuous) }
    static var stripShape: RoundedRectangle { RoundedRectangle(cornerRadius: strip, style: .continuous) }
}

/// VISUAL11 §1.2 spacing on the existing `Space` scale.
enum PageMetrics {
    static let cardPadding: CGFloat = Space.m
    /// The speed test card is airier (F1).
    static let speedCardPadding: CGFloat = Space.l
    /// Hero → next block.
    static let blockGap: CGFloat = Space.xxl
    static let cardGap: CGFloat = Space.s
    static let labelToCard: CGFloat = Space.xs
    static let sectionGap: CGFloat = Space.xl
    static let rowMinHeight: CGFloat = 52
    static let rowPadding: CGFloat = Space.s
    static let avatar: CGFloat = 44
    static let letterTile: CGFloat = 32
    static let pillHeight: CGFloat = 50
    static let smallPillHeight: CGFloat = 44
    static let segmentedHeight: CGFloat = 36
    static let segmentedInset: CGFloat = 3
}

/// VISUAL11 §2 motion: the owner's own durations; `smooth` springs have no bounce.
enum PageMotion {
    static let press = Animation.easeOut(duration: 0.10)
    /// The changed glyphs of a number cross-fade.
    static let tick = Animation.easeOut(duration: 0.12)
    static let quick = Animation.easeOut(duration: 0.16)
    static let grow = Animation.easeOut(duration: 0.20)
    static let expand = Animation.smooth(duration: 0.26)
    /// The segmented pill slides; a knob glides home.
    static let glide = Animation.smooth(duration: 0.28)
    /// A floating toast comes and goes.
    static let float = Animation.smooth(duration: 0.30)

    /// `animation`, or the universal 0.2 s fade under Reduce Motion.
    static func adaptive(_ animation: Animation, _ reduceMotion: Bool) -> Animation {
        reduceMotion ? Motion.reduced : animation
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

/// The panel pills (VISUAL11 §1.5, refs R1–R6): a near-black primary pill with a white label, a
/// grey secondary pill, both capsules with semibold labels. The press scales to 0.97 in 100 ms
/// (no scale under Reduce Motion); colours never animate on press.
struct PagePillStyle: ButtonStyle {
    enum Kind {
        case primary, secondary
    }

    var kind: Kind = .primary
    var height: CGFloat = PageMetrics.pillHeight
    var fullWidth = true

    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme

    func makeBody(configuration: Configuration) -> some View {
        let pressed = configuration.isPressed
        return configuration.label
            .font(.body.weight(.semibold))
            .foregroundStyle(kind == .primary ? PageColor.onPrimary : PageColor.text)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.l)
            .padding(.vertical, Space.xxs)
            .frame(maxWidth: fullWidth ? .infinity : nil, minHeight: height)
            .background {
                Capsule(style: .continuous)
                    .fill(kind == .primary ? PageColor.primary : PageColor.inner)
                    .shadow(color: .black.opacity(kind == .primary && colorScheme == .light && isEnabled ? 0.16 : 0),
                            radius: 4, x: 0, y: 2)
            }
            .overlay {
                Capsule(style: .continuous)
                    .fill(Color.black.opacity(pressed ? 0.06 : 0))
                    .transaction { $0.animation = nil }
            }
            .opacity(isEnabled ? 1 : 0.4)
            .contentShape(Capsule(style: .continuous))
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(pressed ? PageMotion.press : Motion.pressOut, value: pressed)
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

/// A small grey label above a card (`.subheadline`, secondary), aligned with the card's text.
struct PageSectionLabel: View {
    let title: String
    var trailing: String?

    init(_ title: String, trailing: String? = nil) {
        self.title = title
        self.trailing = trailing
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(PageColor.textSecondary)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: Space.s)
            if let trailing {
                Text(trailing)
                    .font(.footnote)
                    .foregroundStyle(PageColor.textTertiary)
            }
        }
        .padding(.horizontal, Space.xxs)
    }
}

/// An inline tint strip inside a card (VISUAL11 §3.1 callouts): a leading symbol, the text and an
/// optional trailing text button. 12 pt corners; never floating.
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
        HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Image(systemName: systemImage)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(foreground)
                .accessibilityHidden(true)
            Text(text)
                .font(.subheadline)
                .foregroundStyle(foreground)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(foreground)
                    .buttonStyle(.plain)
                    .frame(minHeight: Layout.minTapTarget)
                    .contentShape(Rectangle())
            }
        }
        .padding(.horizontal, Space.s)
        .padding(.vertical, actionTitle == nil ? Space.s : 0)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(background, in: PageRadius.stripShape)
        .accessibilityElement(children: .combine)
    }

    private var foreground: Color {
        switch tone {
        case .warning: PageColor.warningText
        case .critical: CuvenColor.criticalText
        case .accent: PageColor.accentText
        case .neutral: PageColor.textSecondary
        }
    }

    private var background: Color {
        switch tone {
        case .warning: PageColor.warningTint
        case .critical: CuvenColor.criticalBG
        case .accent: PageColor.accent.opacity(0.10)
        case .neutral: PageColor.inner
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

/// A 1 px divider inset from the leading text keyline.
struct PageDivider: View {
    var leading: CGFloat = 0

    var body: some View {
        Hairline(color: PageColor.hairline)
            .padding(.leading, leading)
    }
}
