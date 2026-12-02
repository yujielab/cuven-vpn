import SwiftUI
import UIKit

// Cuven Solomon design tokens (DESIGN-UI §3.1–3.3, with the GUIDELINES-UI §8 deltas).
//
// Layout language in one paragraph: a 4 pt grid (the 2 pt half step only inside components), one
// content keyline per card column (K2 = card edge + 16), concentric radii, hairline rings instead
// of shadows, solid content cards and glass only on the floating control layer. Literal metrics
// live here and in the rest of DesignSystem/; screens use these tokens (GUIDELINES-UI §1.1).
// Nothing here depends on VPNController.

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

    // Text. textTertiary is retuned (CRITIQUE-UI I11, GUIDELINES-UI §4.3) so it passes 4.5:1 on
    // canvas, surface, strips and chips in all four modes, not only on surface.
    static let textPrimary = dynamic(0x111417, 0xF2F4F5, 0x000000, 0xFFFFFF)
    static let textSecondary = dynamic(0x5B636B, 0xA3ACB4, 0x3F464D, 0xC5CCD2)
    static let textTertiary = dynamic(0x646C74, 0x87919A, 0x4F575E, 0xA3ACB4)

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
    /// Retuned so the neutral dot reaches 3.34:1 on the card strip (was 2.9, GUIDELINES-UI §4.3).
    static let neutral = dynamic(0x7C858D, 0x7A848D, 0x5C646B, 0xA3ACB4)
    static let neutralBG = dynamic(0xEDEFF1, 0x22272C, 0xE3E6E9, 0x2A3036)
    static let neutralText = dynamic(0x2E353B, 0xE3E7EA, 0x1C2126, 0xFFFFFF)

    // Data visualization slots. Never used for text; status colors are never series colors.
    // Increase Contrast has its own variants (GUIDELINES-UI §4.3 ★IC).
    static let dataPayload = dynamic(0x0E8A74, 0x2BB59A, 0x0B7262, 0x4FD0B4)
    static let dataPadding = dynamic(0x5B63D3, 0x8A92F0, 0x4A52C0, 0xA3AAF7)
    static let dataCover = dynamic(0xB5740F, 0xC28A2A, 0x94600B, 0xD9A445)
    static let dataOverhead = dynamic(0xC2497A, 0xE0759F, 0xA63A66, 0xEE92B6)
    /// Throughput chart: 下载 and 上传 in the speed test's orange and purple, so each direction keeps
    /// one colour across the app (VISUAL11 §1.5; teal stays in the traffic-composition data only).
    static var dataDownload: Color { speedDownload }
    static var dataUpload: Color { speedUpload }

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

    /// The shape that stands in for a status dot under Differentiate Without Color, so the tone
    /// is never told by color alone (GUIDELINES-UI §4.3).
    var shapeGlyph: GlyphState {
        switch self {
        case .success: .done
        case .warning: .paused
        case .critical: .failed
        case .neutral, .accent: .idle
        }
    }
}

// MARK: - Spacing (4 pt grid)

/// Spacing scale on a 4 pt grid (GUIDELINES-UI §1.1, SpaceX `--space-*` plus 20 and 40 for iOS
/// row and section rhythm). `hair` (2 pt) is used only inside components: the number↔unit gap
/// and stacked-bar seams.
enum Space {
    static let hair: CGFloat = 2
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

/// Page and component metrics (GUIDELINES-UI §1.2). Note: this enum shadows SwiftUI's `Layout`
/// protocol inside the module; write `SwiftUI.Layout` for a custom layout conformance
/// (`AnyLayout(HStackLayout())` does not need the name).
enum Layout {
    // Screen margins (K1). The system container margin is 16–20 pt on iPhone and asymmetric on
    // iPhone Duo; until `ContentMarginGuide` is verified in a shipping SDK the fallback applies on
    // every OS: 16 pt when the container is narrower than 414 pt, else 20 pt (GUIDELINES-UI
    // §1.3). Applied once per screen by `cuvenScreenMargins()`; the safe area, including the
    // Duo vertical bar and the floating rail, comes on top by itself.
    static let screenMarginNarrow: CGFloat = Space.m
    static let screenMarginWide: CGFloat = Space.l
    static let screenMarginBreakpoint: CGFloat = 414
    static func screenMargin(forContainerWidth width: CGFloat) -> CGFloat {
        width < screenMarginBreakpoint ? screenMarginNarrow : screenMarginWide
    }

    static let sectionGapCompact: CGFloat = Space.xxl
    static let sectionGapRegular: CGFloat = Space.x3
    static func sectionGap(_ horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        horizontalSizeClass == .regular ? sectionGapRegular : sectionGapCompact
    }
    static func sectionGap(for horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        sectionGap(horizontalSizeClass)
    }

    /// Air above the Home hero: 24 compact, 48 regular (GUIDELINES-UI §2.3 "Hero block").
    static let heroTopCompact: CGFloat = Space.xl
    static let heroTopRegular: CGFloat = Space.x4
    static func heroTop(_ horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        horizontalSizeClass == .regular ? heroTopRegular : heroTopCompact
    }
    static func heroTop(for horizontalSizeClass: UserInterfaceSizeClass?) -> CGFloat {
        heroTop(horizontalSizeClass)
    }
    /// The pill and uptime row to the connect control, and the hero block's bottom air.
    static let heroToControl: CGFloat = Space.xxl
    /// Bottom air under the last card of a scrolling screen.
    static let pageBottom: CGFloat = Space.x4
    /// Air between the navigation bar and the first block of a scrolling screen.
    static let pageTop: CGFloat = Space.xs

    /// Section label to its card.
    static let labelToCard: CGFloat = Space.xs
    /// Card content inset (K1 → K2 and K4 → K1′). Free content in a card gets the same vertical
    /// inset; rows bring their own vertical padding.
    static let cardPaddingH: CGFloat = Space.m
    static let cardPaddingV: CGFloat = Space.m
    /// Vertical padding of one setting row inside a card: a little less than the horizontal
    /// inset, because the line height already adds about 3 pt (Kumo rule 6).
    static let rowPaddingV: CGFloat = 14
    /// Vertical padding of checklist and key-value rows.
    static let compactRowPaddingV: CGFloat = Space.s
    /// Minimum height of a setting, option or checklist row.
    static let rowMinHeight: CGFloat = 52
    /// Title to description.
    static let rowTextSpacing: CGFloat = Space.xxs
    /// Description to the value chip under it.
    static let chipTopGap: CGFloat = Space.xs
    /// The smallest gap between a text column and a trailing control.
    static let controlGap: CGFloat = Space.m
    /// Card to card inside one section, and the stat tile grid gap.
    static let cardGap: CGFloat = Space.s
    /// Card header strip: 40 static (44 when tappable).
    static let stripHeight: CGFloat = 40

    /// `textColumnMax`: settings pages, pickers, sheets, prose.
    static let readableWidth: CGFloat = 640
    /// `dashboardMax`: Home, Monitor, Servers.
    static let dashboardWidth: CGFloat = 960

    // Floating rail (GUIDELINES-UI §2.3 "Rail"): a 72 pt capsule with 52 pt items at inset 10, so
    // the selection circle is concentric (r 26 = 36 − 10).
    static let railWidth: CGFloat = 72
    static let railItem: CGFloat = 52
    static let railInset: CGFloat = 10
    static let railItemSpacing: CGFloat = Space.xxs
    static let railStatusHeight: CGFloat = 36
    static let railDividerWidth: CGFloat = 28
    static let railDividerInset: CGFloat = 6
    static let railSymbolSize: CGFloat = 20
    static let railGlyphSize: CGFloat = 16
    static let railGlyphCap: CGFloat = 24
    /// Floating capsules (rail, SaveBar) keep at least this much from the safe edge.
    static let floatingMargin: CGFloat = Space.m

    // SaveBar (GUIDELINES-UI §2.3): a 56 pt capsule whose 44 pt button sits at inset 6
    // (r 22 = 28 − 6); the message starts 16 from the capsule edge.
    static let saveBarHeight: CGFloat = 56
    static let saveBarButtonInset: CGFloat = 6
    static let saveBarTextInset: CGFloat = Space.m

    static let minTapTarget: CGFloat = 44
    /// The connect control (`.controlSize(.extraLarge)` on iOS 26+).
    static let primaryButtonHeight: CGFloat = 56
    /// A primary button inside a card (`.controlSize(.large)`).
    static let inCardButtonHeight: CGFloat = 50
    /// Glyphs in card titles and in-card buttons never grow past this at accessibility sizes.
    static let cardGlyphCap: CGFloat = 32
    /// Glyphs in a row's icon column never grow past this.
    static let iconGlyphCap: CGFloat = 28

    /// Minimum width of a stat tile before the grid drops a column (scale with Dynamic Type at
    /// the call site, e.g. `@ScaledMetric(relativeTo: .title) var tileMin = Layout.tileMinWidth`).
    static let tileMinWidth: CGFloat = 150
    static let tileMinHeight: CGFloat = 88
    static let tilePaddingV: CGFloat = 14
    /// `twoColumnMin`: minimum width of one column before a two-column page falls back to one
    /// column (scale it with `@ScaledMetric(relativeTo: .body)`).
    static let columnMinWidth: CGFloat = 340
    /// The gutter between two content columns.
    static let columnGap: CGFloat = Space.xl
}

/// Metrics of the Home hero (GUIDELINES-UI §2.3 "Hero block").
enum HeroMetrics {
    /// The hero glyph never grows past this at accessibility sizes (GUIDELINES-UI §4.2).
    static let glyphCap: CGFloat = 120
    /// The in-app logo beside the wordmark.
    static let logoCap: CGFloat = 28
    /// The connect control's glyph box cap.
    static let controlGlyphCap: CGFloat = 28
    /// The connect control is as wide as the hero column, but never wider than this
    /// (GUIDELINES-UI §2.3 "Primary button: connect control").
    static let controlMaxWidth: CGFloat = 420
    /// Minimum label height inside the connect control, so the capsule never shrinks when the
    /// label changes.
    static let controlLabelMinHeight: CGFloat = 30
    /// The logo in the 关于 header never grows past this.
    static let aboutLogoCap: CGFloat = 80
    /// The 关于 logo's corner radius as a fraction of its size (the app-icon squircle).
    static let aboutLogoCornerFraction: CGFloat = 0.225
}

// MARK: - Keylines

/// Named keylines inside a card, measured from the card's leading or trailing edge
/// (GUIDELINES-UI §2.1: K2 = K1 + 16, K3 = K2 + 40, K4 = card trailing − 16).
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

/// Radii (GUIDELINES-UI §2.2): cards and tiles 20, callouts 12 (the nested minimum), capsules
/// for buttons, chips, pills and floating bars.
enum Radius {
    static let callout: CGFloat = 12
    static let card: CGFloat = 20
    static let tile: CGFloat = card
    static let viewfinder: CGFloat = 22
    /// The outer ends of a stacked bar (block ends, not a capsule).
    static let barEnd: CGFloat = 4

    /// Concentric radius for a shape nested `inset` points inside a parent of radius `outer`
    /// (radius = parent radius − padding), never below `minimum`.
    static func concentric(_ outer: CGFloat, inset: CGFloat, minimum: CGFloat = 4) -> CGFloat {
        max(minimum, outer - inset)
    }

    /// A shape nested `inset` points inside a card: max(20 − inset, minimum) (callout minimum 12,
    /// recessed sub-panel minimum 8).
    static func nested(inset: CGFloat, minimum: CGFloat) -> CGFloat {
        concentric(card, inset: inset, minimum: minimum)
    }

    static var cardShape: RoundedRectangle { RoundedRectangle(cornerRadius: card, style: .continuous) }
    static var tileShape: RoundedRectangle { RoundedRectangle(cornerRadius: tile, style: .continuous) }
    static var calloutShape: RoundedRectangle { RoundedRectangle(cornerRadius: callout, style: .continuous) }
}

// MARK: - Elevation

/// Elevation (GUIDELINES-UI §4.4). Never a ring and a shadow on the same element.
enum Elevation {
    /// Flat: the canvas.
    case e0
    /// Cards, tiles and dashed cards: `surface` and a hairline ring, no shadow (Kumo rule 8).
    case e1
    /// Floating fallback on iOS 17–25 (rail, SaveBar): material and a shadow, no ring. With
    /// Increase Contrast no shadow (the fallback draws a borderStrong ring instead). iOS 26 glass
    /// brings its own depth.
    case e2
}

private struct ElevationModifier: ViewModifier {
    let level: Elevation
    @Environment(\.colorScheme) var colorScheme
    @Environment(\.colorSchemeContrast) var contrast

    func body(content: Content) -> some View {
        switch level {
        case .e0, .e1:
            content
        case .e2:
            if contrast == .increased {
                content
            } else {
                content.shadow(color: .black.opacity(colorScheme == .dark ? 0.4 : 0.10), radius: 20, x: 0, y: 8)
            }
        }
    }
}

/// A 1 px separator (1 pt with Increase Contrast).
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
    /// 1 / displayScale; 1 pt under Increase Contrast (GUIDELINES-UI §2.3).
    static func width(displayScale: CGFloat, contrast: ColorSchemeContrast) -> CGFloat {
        contrast == .increased ? 1 : 1 / max(displayScale, 1)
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

    /// A hairline ring inside `shape` (1 px, 1 pt with Increase Contrast).
    func cuvenHairlineRing<S: InsettableShape>(_ shape: S, color: Color = CuvenColor.hairline) -> some View {
        modifier(HairlineRing(shape: shape, color: color))
    }

    /// Solid content surface (e1): fill and hairline ring, no shadow (cards and tiles; never
    /// glass).
    func cuvenSurface<S: InsettableShape>(_ shape: S, fill: Color = CuvenColor.surface) -> some View {
        background(fill, in: shape)
            .clipShape(shape)
            .cuvenHairlineRing(shape)
    }
}

// MARK: - Typography

/// Text styles (GUIDELINES-UI §4.2). Custom sizes scale with Dynamic Type through @ScaledMetric
/// and are capped so hero text never runs off screen at AX sizes. Chinese text is never tracked;
/// only the Latin wordmark is. Weights are 400, 500 and 600 only.
enum CuvenTextStyle: Hashable {
    case wordmark, display, metricXL, metricL, metricText, metricUnit
    case cardTitle, rowTitle, rowDetail, sectionLabel, stripLabel
    case chip, pill, badge, mono, caption, reason, button, buttonSmall

    /// The style's default color, or nil to inherit. `cuvenFont` applies it on the inside, so an
    /// outer `.foregroundStyle` does not override it; pass `color:` instead.
    var defaultColor: Color? {
        switch self {
        case .wordmark, .metricUnit, .rowDetail, .sectionLabel, .stripLabel, .reason: CuvenColor.textSecondary
        case .caption: CuvenColor.textTertiary
        default: nil
        }
    }

    /// Text style the font scales with.
    var relativeTo: Font.TextStyle {
        switch self {
        case .wordmark, .pill, .mono, .reason: .footnote
        case .display, .metricXL: .largeTitle
        case .metricL, .metricText: .title
        case .metricUnit, .rowDetail, .sectionLabel, .stripLabel, .chip, .buttonSmall: .subheadline
        case .cardTitle: .title3
        case .rowTitle, .button: .body
        case .caption, .badge: .caption
        }
    }
}

private struct CuvenFontModifier: ViewModifier {
    let style: CuvenTextStyle
    let color: Color?

    @ScaledMetric(relativeTo: .footnote) var wordmarkSize: CGFloat = 13
    @ScaledMetric(relativeTo: .largeTitle) var displaySize: CGFloat = 40
    @ScaledMetric(relativeTo: .largeTitle) var metricXLSize: CGFloat = 40
    @ScaledMetric(relativeTo: .title) var metricLSize: CGFloat = 28
    @ScaledMetric(relativeTo: .subheadline) var metricUnitSize: CGFloat = 15

    func body(content: Content) -> some View {
        let styled = content
            .font(font)
            .tracking(style == .wordmark ? 3 : 0)
            .lineSpacing(style == .rowDetail ? Space.hair : 0)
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
        // Metric numerals use the condensed width (the DIN "instrument" feel without a bundled
        // face, and narrower on the 350 pt Duo outer column). Never on CJK, units or text.
        case .metricXL: .system(size: min(metricXLSize, 56), weight: .semibold).width(.condensed).monospacedDigit()
        case .metricL: .system(size: min(metricLSize, 44), weight: .semibold).width(.condensed).monospacedDigit()
        // A word in a metric's place (a protocol name in a stat tile): metricL's size and weight
        // in the standard width, since condensed is for numerals only.
        case .metricText: .system(size: min(metricLSize, 44), weight: .semibold)
        case .metricUnit: .system(size: min(metricUnitSize, 24), weight: .medium)
        case .cardTitle: .title3.weight(.semibold)
        case .rowTitle: .body.weight(.semibold)
        case .rowDetail: .subheadline
        // Labels above cards: .subheadline medium, no tracking, no uppercase (iOS 26 headers are
        // not all-caps, and CJK is never tracked).
        case .sectionLabel, .stripLabel: .subheadline.weight(.medium)
        case .chip: .subheadline.weight(.medium)
        case .pill: .footnote.weight(.medium)
        case .badge: .caption.weight(.medium)
        // Machine data is one step smaller than the text around it (Kumo rule 11).
        case .mono: .footnote.monospaced()
        case .caption: .caption
        // Disabled reasons and footnotes: footnote, secondary, full opacity.
        case .reason: .footnote
        case .button: .body.weight(.semibold)
        case .buttonSmall: .subheadline.weight(.semibold)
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
    /// (K3) whatever the symbol's own width.
    func cuvenIconColumn() -> some View {
        frame(width: Keyline.iconColumn)
    }

    /// The per-symbol optical offset of a symbol drawn alone in a fixed frame (rail items, glass
    /// circles, callout icons), GUIDELINES-UI §3.1. `size` is the symbol's point size. Layout
    /// never changes; only the ink moves, by at most 1.5 pt.
    func cuvenOpticalOffset(_ systemName: String, size: CGFloat) -> some View {
        offset(CuvenSymbol.optical(systemName, size: size))
    }
}

/// Optical centering of SF Symbols (GUIDELINES-UI §3.1). Fractions of the symbol's point size,
/// positive y is down; every other symbol is centered mathematically. Never applied to system
/// tab bar or toolbar items, which the system lays out.
enum CuvenSymbol {
    static func optical(_ systemName: String, size: CGFloat) -> CGSize {
        let fraction: (x: CGFloat, y: CGFloat)
        switch systemName {
        // The arrow's mass is at the top (not applied when rotated).
        case "chevron.down": fraction = (0, 0.03)
        // The centroid of a right triangle sits left of its box center.
        case "play.fill": fraction = (0.06, 0)
        // Shields carry their mass in the wide upper part.
        case "shield.lefthalf.filled", "lock.shield", "checkmark.shield": fraction = (0, 0.03)
        // A triangle carries its mass in the wide base.
        case "exclamationmark.triangle", "exclamationmark.triangle.fill": fraction = (0, -0.03)
        // A heavy body under a light shackle.
        case "lock.fill": fraction = (0, -0.02)
        default: fraction = (0, 0)
        }
        let limit: CGFloat = 1.5
        return CGSize(width: min(max(fraction.x * size, -limit), limit),
                      height: min(max(fraction.y * size, -limit), limit))
    }
}

/// The disclosure chevron, its frame's trailing edge on the trailing control keyline (K4). The
/// glyph's side bearing leaves its ink at most 1.5 pt inside K4, which is accepted (no nudge);
/// the hit area belongs to the whole row. The down chevron rotates about its frame center.
struct CuvenChevron: View {
    enum Direction { case forward, down }
    var direction: Direction = .forward
    var expanded = false

    @ScaledMetric(relativeTo: .footnote) private var symbolSize: CGFloat = 13

    var body: some View {
        let name = direction == .forward ? "chevron.forward" : "chevron.down"
        let rotated = direction == .down && expanded
        Image(systemName: name)
            .font(.footnote.weight(.semibold))
            .imageScale(.small)
            .foregroundStyle(CuvenColor.textTertiary)
            .offset(rotated ? .zero : CuvenSymbol.optical(name, size: symbolSize))
            .rotationEffect(.degrees(rotated ? 180 : 0))
            .accessibilityHidden(true)
    }
}
