import SwiftUI
import UIKit

// Cuven Solomon design tokens (DESIGN-UI §3.1–3.3).
//
// Layout language in one paragraph: an 8 pt grid (4 pt half steps only inside components), one
// content keyline per card column, concentric radii, hairlines instead of boxes, solid content
// cards and glass only on the floating control layer. Nothing here depends on VPNController.

// MARK: - Color

/// Semantic colors. Every token has four variants: light, dark, light with Increase Contrast and
/// dark with Increase Contrast, resolved by UIKit from the current trait collection, so they
/// follow the system appearance, the in-app appearance override and the contrast setting.
enum CuvenColor {
    // Surfaces (the page background is always explicit, under the safe area).
    static let canvas = dynamic(0xF5F6F7, 0x0B0D0F, 0xEEF0F2, 0x000000)
    static let surface = dynamic(0xFFFFFF, 0x15181B, 0xFFFFFF, 0x121417)
    static let surfaceStrip = dynamic(0xF0F2F3, 0x1B1F23, 0xE8EBEE, 0x1A1E22)
    static let sunken = dynamic(0xEDEFF1, 0x22272C, 0xE3E6E9, 0x2A3036)
    static let hairline = dynamic(0xE3E6E8, 0x2A2F35, 0xB9C0C6, 0x4A525A)
    static let borderStrong = dynamic(0xCDD2D6, 0x3A4148, 0x8E979F, 0x6B747C)

    // Text. textTertiary is retuned (CRITIQUE-UI I11) so it passes 4.5:1 on canvas, surface,
    // strips and chips, not only on surface.
    static let textPrimary = dynamic(0x111417, 0xF2F4F5, 0x000000, 0xFFFFFF)
    static let textSecondary = dynamic(0x5B636B, 0xA3ACB4, 0x3F464D, 0xC5CCD2)
    static let textTertiary = dynamic(0x646C74, 0x87919A, 0x545B62, 0x9AA3AB)

    // Cuven teal: toggles, prominent buttons, links, checkmarks.
    static let accent = dynamic(0x0C7A68, 0x2BC2A6, 0x095F51, 0x4FD6BC)
    static let accentPressed = dynamic(0x0A6657, 0x24A890, 0x074D42, 0x3FC3AA)
    static let onAccent = dynamic(0xFFFFFF, 0x04201B, 0xFFFFFF, 0x04201B)
    static let accentTint = dynamic(0xE3F3F0, 0x0F2E29, 0xD5ECE7, 0x123A33)
    static let accentTintText = dynamic(0x0A5C4F, 0x6FDCC6, 0x084C41, 0x8BE7D4)

    // Status: solid (glyph, dot), BG (pill fill), Text (pill text).
    static let success = dynamic(0x1E8E4E, 0x34C77B, 0x157A41, 0x4FD68E)
    static let successBG = dynamic(0xE6F4EC, 0x10291C, 0xDDF0E4, 0x123221)
    static let successText = dynamic(0x146B3A, 0x5BD898, 0x0F5A30, 0x7BE5AE)
    static let warning = dynamic(0xB87400, 0xF0A830, 0xA86500, 0xFFBE4D)
    static let warningBG = dynamic(0xFFF3DC, 0x2E2210, 0xFBEACB, 0x3A2B12)
    static let warningText = dynamic(0x8A5200, 0xF5BD5C, 0x6E4100, 0xFFCF7A)
    static let critical = dynamic(0xC8332B, 0xFF6B5E, 0xB02A23, 0xFF8478)
    static let criticalBG = dynamic(0xFBE9E7, 0x34140F, 0xF8DEDB, 0x3D1813)
    static let criticalText = dynamic(0xA3261F, 0xFF8A7F, 0x8A1D17, 0xFFA39A)
    static let neutral = dynamic(0x8A939B, 0x7A848D, 0x5C646B, 0xA3ACB4)
    static let neutralBG = dynamic(0xEDEFF1, 0x22272C, 0xE3E6E9, 0x2A3036)
    static let neutralText = dynamic(0x2E353B, 0xE3E7EA, 0x1C2126, 0xFFFFFF)

    // Data visualization slots. Never used for text; status colors are never series colors.
    static let dataPayload = dynamic(0x0E8A74, 0x2BB59A, 0x0E8A74, 0x2BB59A)
    static let dataPadding = dynamic(0x5B63D3, 0x8A92F0, 0x5B63D3, 0x8A92F0)
    static let dataCover = dynamic(0xB5740F, 0xC28A2A, 0xB5740F, 0xC28A2A)
    static let dataOverhead = dynamic(0xC2497A, 0xE0759F, 0xC2497A, 0xE0759F)
    /// Throughput chart: 下载 uses the payload teal, 上传 the indigo slot (§2.2 a).
    static let dataDownload = dataPayload
    static let dataUpload = dataPadding

    /// A color with light, dark, light-HC and dark-HC variants given as 0xRRGGBB.
    static func dynamic(_ light: UInt32, _ dark: UInt32, _ lightHC: UInt32, _ darkHC: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let high = traits.accessibilityContrast == .high
            switch (traits.userInterfaceStyle == .dark, high) {
            case (false, false): return UIColor(cuvenHex: light)
            case (true, false): return UIColor(cuvenHex: dark)
            case (false, true): return UIColor(cuvenHex: lightHC)
            case (true, true): return UIColor(cuvenHex: darkHC)
            }
        })
    }
}

extension UIColor {
    /// 0xRRGGBB, opaque.
    convenience init(cuvenHex hex: UInt32) {
        self.init(red: CGFloat((hex >> 16) & 0xFF) / 255,
                  green: CGFloat((hex >> 8) & 0xFF) / 255,
                  blue: CGFloat(hex & 0xFF) / 255,
                  alpha: 1)
    }
}

/// Semantic tone for pills, callouts, chips and glyph tints. Status is never color alone: a pill
/// always carries a glyph or dot plus text.
enum StatusTone: Hashable {
    case success, warning, critical, neutral, accent

    /// Solid color for dots and glyphs.
    var solid: Color {
        switch self {
        case .success: CuvenColor.success
        case .warning: CuvenColor.warning
        case .critical: CuvenColor.critical
        case .neutral: CuvenColor.neutral
        case .accent: CuvenColor.accent
        }
    }

    /// Pill and callout background.
    var background: Color {
        switch self {
        case .success: CuvenColor.successBG
        case .warning: CuvenColor.warningBG
        case .critical: CuvenColor.criticalBG
        case .neutral: CuvenColor.neutralBG
        case .accent: CuvenColor.accentTint
        }
    }

    /// Text on `background` (all pairs ≥ 4.5:1).
    var text: Color {
        switch self {
        case .success: CuvenColor.successText
        case .warning: CuvenColor.warningText
        case .critical: CuvenColor.criticalText
        case .neutral: CuvenColor.neutralText
        case .accent: CuvenColor.accentTintText
        }
    }

    /// Default callout icon for the tone (§3.5).
    var symbol: String {
        switch self {
        case .success: "checkmark.circle"
        case .warning: "exclamationmark.triangle"
        case .critical: "exclamationmark.circle"
        case .neutral, .accent: "info.circle"
        }
    }
}

// MARK: - Spacing (8 pt grid)

/// Spacing scale on an 8 pt grid. The 4 pt half steps (`xxs`, `s`, `l`) are for spacing inside
/// a component (title to description, icon to text, chip padding); blocks, cards and sections
/// step in multiples of 8.
enum Space {
    static let xxs: CGFloat = 4
    static let xs: CGFloat = 8
    static let s: CGFloat = 12
    static let m: CGFloat = 16
    static let l: CGFloat = 20
    static let xl: CGFloat = 24
    static let xxl: CGFloat = 32
    static let x3: CGFloat = 40
    static let x4: CGFloat = 48
    static let x5: CGFloat = 64
}

// MARK: - Layout

/// Page and component metrics. Note: this enum shadows SwiftUI's `Layout` protocol inside the
/// module; write `SwiftUI.Layout` for a custom layout conformance (`AnyLayout(HStackLayout())`
/// does not need the name).
enum Layout {
    // Page gutters (size class is used for chrome and gutters only; column counts come from the
    // available width, CRITIQUE-UI B2).
    static let gutterCompact: CGFloat = 20
    static let gutterRegular: CGFloat = 40
    static func gutter(_ horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        horizontalSizeClass == .regular ? gutterRegular : gutterCompact
    }
    static func gutter(for horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        gutter(horizontalSizeClass)
    }

    static let sectionGapCompact: CGFloat = 32
    static let sectionGapRegular: CGFloat = 40
    static func sectionGap(_ horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        horizontalSizeClass == .regular ? sectionGapRegular : sectionGapCompact
    }
    static func sectionGap(for horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        sectionGap(horizontalSizeClass)
    }

    static let heroTopCompact: CGFloat = 24
    static let heroTopRegular: CGFloat = 64
    static func heroTop(_ horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        horizontalSizeClass == .regular ? heroTopRegular : heroTopCompact
    }
    static func heroTop(for horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        heroTop(horizontalSizeClass)
    }

    /// Section label to its card.
    static let labelToCard: CGFloat = 8
    /// Card content inset (keyline K2 from the card edge). Vertical padding around text is
    /// smaller than horizontal because the line height already adds air.
    static let cardPaddingH: CGFloat = 20
    static let cardPaddingV: CGFloat = 20
    /// Vertical padding of one list row inside a card.
    static let rowPaddingV: CGFloat = 16
    /// Title to description.
    static let rowTextSpacing: CGFloat = 4
    /// Description to the value chip under it.
    static let chipTopGap: CGFloat = 8
    /// Card to card inside one section.
    static let cardGap: CGFloat = 16

    static let readableWidth: CGFloat = 640
    static let dashboardWidth: CGFloat = 960
    static let railWidth: CGFloat = 72
    static let railItem: CGFloat = 52
    static let railMargin: CGFloat = 16
    static let railReserve: CGFloat = 104
    static let minTapTarget: CGFloat = 44
    /// Minimum width of a stat tile before the grid drops a column (scale with Dynamic Type at
    /// the call site, e.g. `@ScaledMetric(relativeTo: .title) var tileMin = Layout.tileMinWidth`).
    static let tileMinWidth: CGFloat = 150
    /// Minimum column width before a two-column page falls back to one column.
    static let columnMinWidth: CGFloat = 340
    static let columnGap: CGFloat = 48
}

// MARK: - Keylines

/// Named keylines inside a card, measured from the card's leading or trailing edge.
///
/// - `content`: the content leading edge (K2). Section labels above a card, row titles without
///   icons, numerals, chips and hairlines start here.
/// - `text`: the text-after-icon edge (K3). In rows with an icon the icon sits centered in a
///   fixed `iconColumn` frame and the text starts here, so every row in a card shares one text
///   edge whatever the symbol's width.
/// - `trailing`: the trailing control edge. Chips, chevrons, toggles, checkmarks and right-aligned
///   values end here; larger tap targets hang outside it.
enum Keyline {
    static let content: CGFloat = Layout.cardPaddingH
    static let iconColumn: CGFloat = 28
    static let iconGap: CGFloat = 12
    static let text: CGFloat = content + iconColumn + iconGap
    static let trailing: CGFloat = Layout.cardPaddingH
    /// Width of the icon column plus its gap: the leading inset of text relative to `content`.
    static let textAfterIcon: CGFloat = iconColumn + iconGap
    /// A large icon well (server cards, flow nodes).
    static let iconWell: CGFloat = 44
}

// MARK: - Radius (all continuous corners)

enum Radius {
    static let icon: CGFloat = 10
    static let callout: CGFloat = 14
    static let tile: CGFloat = 20
    static let card: CGFloat = 22
    static let viewfinder: CGFloat = 22

    /// Concentric radius for a shape nested `inset` points inside a parent of radius `outer`
    /// (radius = parent radius − padding), never below `minimum`.
    static func concentric(_ outer: CGFloat, inset: CGFloat, minimum: CGFloat = 4) -> CGFloat {
        max(minimum, outer - inset)
    }

    static var cardShape: RoundedRectangle { RoundedRectangle(cornerRadius: card, style: .continuous) }
    static var tileShape: RoundedRectangle { RoundedRectangle(cornerRadius: tile, style: .continuous) }
    static var calloutShape: RoundedRectangle { RoundedRectangle(cornerRadius: callout, style: .continuous) }
    static var iconShape: RoundedRectangle { RoundedRectangle(cornerRadius: icon, style: .continuous) }
}

// MARK: - Elevation

enum Elevation {
    /// Flat (dark cards; Cloudflare flatness).
    case e0
    /// Light cards and tiles: a 4 % shadow under the hairline ring. Dark: hairline only.
    case e1
    /// Floating fallback (rail, SaveBar on iOS 17–25). iOS 26 glass brings its own depth.
    case e2
}

private struct ElevationModifier: ViewModifier {
    let level: Elevation
    @Environment(\.colorScheme) var colorScheme

    func body(content: Content) -> some View {
        let dark = colorScheme == .dark
        switch level {
        case .e0:
            content
        case .e1:
            content.shadow(color: .black.opacity(dark ? 0 : 0.04), radius: 8, x: 0, y: 2)
        case .e2:
            content.shadow(color: .black.opacity(dark ? 0.5 : 0.10), radius: 20, x: 0, y: 8)
        }
    }
}

/// A 1 px separator (1.5 px with Increase Contrast).
struct Hairline: View {
    var color: Color = CuvenColor.hairline
    @Environment(\.displayScale) var displayScale
    @Environment(\.colorSchemeContrast) var contrast

    var body: some View {
        Rectangle()
            .fill(color)
            .frame(height: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
            .accessibilityHidden(true)
    }
}

enum HairlineMetrics {
    static func width(displayScale: CGFloat, contrast: ColorSchemeContrast) -> CGFloat {
        let pixel = 1 / max(displayScale, 1)
        return contrast == .increased ? pixel * 1.5 : pixel
    }
}

/// Hairline ring around a shape, drawn inside the edge so it adds no layout.
private struct HairlineRing<S: InsettableShape>: ViewModifier {
    let shape: S
    var color: Color = CuvenColor.hairline
    @Environment(\.displayScale) var displayScale
    @Environment(\.colorSchemeContrast) var contrast

    func body(content: Content) -> some View {
        content.overlay {
            shape.strokeBorder(color, lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
        }
    }
}

extension View {
    func cuvenElevation(_ level: Elevation) -> some View {
        modifier(ElevationModifier(level: level))
    }

    /// A hairline ring inside `shape` (1 px, 1.5 px with Increase Contrast).
    func cuvenHairlineRing<S: InsettableShape>(_ shape: S, color: Color = CuvenColor.hairline) -> some View {
        modifier(HairlineRing(shape: shape, color: color))
    }

    /// Solid content surface: fill, hairline ring and e1 elevation (cards and tiles; never glass).
    func cuvenSurface<S: InsettableShape>(_ shape: S, fill: Color = CuvenColor.surface) -> some View {
        background(fill, in: shape)
            .clipShape(shape)
            .cuvenHairlineRing(shape)
            .cuvenElevation(.e1)
    }
}

// MARK: - Typography

/// Text styles (DESIGN-UI §3.2). Custom sizes scale with Dynamic Type through @ScaledMetric and
/// are capped so hero text never runs off screen at AX sizes. Chinese text is never tracked;
/// only the Latin wordmark is.
enum CuvenTextStyle: Hashable {
    case wordmark, display, metricXL, metricL, metricUnit
    case cardTitle, rowTitle, rowDetail, sectionLabel
    case chip, pill, mono, caption, button

    /// The style's default color, or nil to inherit. `cuvenFont` applies it on the inside, so an
    /// outer `.foregroundStyle` does not override it; pass `color:` instead.
    var defaultColor: Color? {
        switch self {
        case .wordmark, .metricUnit, .rowDetail, .sectionLabel: CuvenColor.textSecondary
        case .caption: CuvenColor.textTertiary
        default: nil
        }
    }

    /// Text style the font scales with.
    var relativeTo: Font.TextStyle {
        switch self {
        case .wordmark, .sectionLabel, .pill: .footnote
        case .display, .metricXL: .largeTitle
        case .metricL: .title
        case .metricUnit, .rowDetail, .chip, .mono: .subheadline
        case .cardTitle: .title3
        case .rowTitle, .button: .body
        case .caption: .caption
        }
    }
}

private struct CuvenFontModifier: ViewModifier {
    let style: CuvenTextStyle
    let color: Color?

    @ScaledMetric(relativeTo: .footnote) var wordmarkSize: CGFloat = 13
    @ScaledMetric(relativeTo: .largeTitle) var displaySize: CGFloat = 44
    @ScaledMetric(relativeTo: .largeTitle) var metricXLSize: CGFloat = 40
    @ScaledMetric(relativeTo: .title) var metricLSize: CGFloat = 28
    @ScaledMetric(relativeTo: .subheadline) var metricUnitSize: CGFloat = 15

    func body(content: Content) -> some View {
        let styled = content
            .font(font)
            .tracking(style == .wordmark ? 3 : 0)
            .lineSpacing(style == .rowDetail ? 2 : 0)
            .textCase(style == .wordmark ? .uppercase : nil)
            .accessibilityAddTraits(style == .sectionLabel ? .isHeader : [])
        if let resolved = color ?? style.defaultColor {
            styled.foregroundStyle(resolved)
        } else {
            styled
        }
    }

    private var font: Font {
        switch style {
        case .wordmark: .system(size: min(wordmarkSize, 20), weight: .semibold)
        case .display: .system(size: min(displaySize, 60), weight: .semibold)
        case .metricXL: .system(size: min(metricXLSize, 56), weight: .semibold).monospacedDigit()
        case .metricL: .system(size: min(metricLSize, 44), weight: .semibold).monospacedDigit()
        case .metricUnit: .system(size: min(metricUnitSize, 24), weight: .medium)
        case .cardTitle: .title3.weight(.semibold)
        case .rowTitle: .body.weight(.semibold)
        case .rowDetail: .subheadline
        case .sectionLabel: .footnote.weight(.semibold)
        case .chip: .subheadline.weight(.medium)
        case .pill: .footnote.weight(.medium)
        case .mono: .subheadline.monospaced()
        case .caption: .caption
        case .button: .body.weight(.semibold)
        }
    }
}

extension View {
    /// Applies a Cuven text style: font (Dynamic Type), tracking, line spacing, digits, the header
    /// trait for section labels, and the style's default color (DESIGN-UI §3.2). To color a styled
    /// text differently, pass `color:`; an outer `.foregroundStyle` would lose to the default.
    func cuvenFont(_ style: CuvenTextStyle, color: Color? = nil) -> some View {
        modifier(CuvenFontModifier(style: style, color: color))
    }
}

// MARK: - Optical alignment

/// Cap heights of SF Pro at the default ("Large") size, per text style; used to center icons on
/// the first line of text instead of the text block.
enum OpticalMetrics {
    static func capHeight(_ style: Font.TextStyle) -> CGFloat {
        let size: CGFloat
        switch style {
        case .largeTitle: size = 34
        case .title: size = 28
        case .title2: size = 22
        case .title3: size = 20
        case .headline, .body: size = 17
        case .callout: size = 16
        case .subheadline: size = 15
        case .footnote: size = 13
        case .caption: size = 12
        case .caption2: size = 11
        default: size = 17
        }
        return (size * 0.705).rounded(.toNearestOrAwayFromZero)
    }
}

private struct FirstLineCentered: ViewModifier {
    @ScaledMetric private var capHeight: CGFloat

    init(style: Font.TextStyle) {
        _capHeight = ScaledMetric(wrappedValue: OpticalMetrics.capHeight(style), relativeTo: style)
    }

    func body(content: Content) -> some View {
        content.alignmentGuide(.firstTextBaseline) { d in
            d[VerticalAlignment.center] + capHeight / 2
        }
    }
}

extension View {
    /// Centers this view (an icon, a dot, a glyph, a toggle) on the cap height of the first line
    /// of an adjacent text in `style`, inside an `HStack(alignment: .firstTextBaseline)`. Never
    /// center an icon on a multi-line block.
    func cuvenCenterOnFirstLine(of style: Font.TextStyle = .body) -> some View {
        modifier(FirstLineCentered(style: style))
    }

    /// Puts an SF Symbol in the fixed icon column, so every row's text starts on `Keyline.text`
    /// whatever the symbol's own width. `nudge` moves asymmetric symbols by a fraction of a
    /// point for optical centering (positive = right).
    func cuvenIconColumn(nudge: CGFloat = 0) -> some View {
        frame(width: Keyline.iconColumn)
            .offset(x: nudge)
    }

    /// Latin all-caps text in a capsule (QUIC, TCP, IPv6) has no descenders and looks too high
    /// when centered on its line box; this lowers it by half a point. Not for Chinese text.
    func cuvenCapsNudge() -> some View {
        offset(y: 0.5)
    }
}

/// The disclosure chevron, aligned to the trailing control keyline. Its glyph carries a right
/// side bearing, so it is nudged half a point outward; the hit area belongs to the whole row.
struct CuvenChevron: View {
    enum Direction { case forward, down }
    var direction: Direction = .forward
    var expanded = false

    var body: some View {
        Image(systemName: direction == .forward ? "chevron.forward" : "chevron.down")
            .font(.footnote.weight(.semibold))
            .imageScale(.small)
            .foregroundStyle(CuvenColor.textTertiary)
            .rotationEffect(.degrees(direction == .down && expanded ? 180 : 0))
            .offset(x: direction == .forward ? 0.5 : 0)
            .accessibilityHidden(true)
    }
}
