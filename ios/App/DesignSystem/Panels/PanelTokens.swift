import SwiftUI

// The Panels language (SPEC11 §2.1, VISUAL11 §1): the flat light-grey canvas, white cards with a
// 22 pt continuous radius, a hairline and a very soft shadow, grey inner panels, near-black text
// and a single blue accent. These tokens sit next to `CuvenColor`, `Space`, `Radius` and `Motion`
// and are all prefixed `panel` (or live in `Panel*` enums), so they never collide with the legacy
// tokens or with the speed test's own (`speed*`, `SpeedMotion`).
//
// VISUAL11 names → tokens here: accentBlue → panelAccent, accentBlueText → panelAccentText,
// accentBlueTint → panelAccentTint (its text → panelAccentTintText), changedDot → panelChangedDot,
// lockedFill / lockedGlyph → panelLockedFill / panelLockedGlyph, checkboxStroke →
// panelCheckboxStroke, warningBG / warningText (R3 amber) → panelWarningTint / panelWarningText.
// Every color has light, dark, light Increase Contrast and dark Increase Contrast values.

extension CuvenColor {
    // MARK: Surfaces

    /// The page: #F4F4F4 (R3–R7, VISUAL11 C19); black in dark mode.
    static let panelCanvas = dynamic(0xF4F4F4, 0x000000, 0xEDEDEF, 0x000000)
    /// Cards: white; elevated dark grey in dark mode.
    static let panelCard = dynamic(0xFFFFFF, 0x1C1C1E, 0xFFFFFF, 0x1C1C1E)
    /// Inner panels, grey pills, the segmented track, fill-slider rows (R3, R7).
    static let panelInner = dynamic(0xF1F1F3, 0x2C2C2E, 0xE6E6E9, 0x3A3A3C)
    /// Card borders and dividers. Increase Contrast uses #B9BBC0 / #5A5A5F (VISUAL11 §1.4).
    static let panelHairline = dynamic(0xE5E5E7, 0x333335, 0xB9BBC0, 0x5A5A5F)

    // MARK: Text (VISUAL11 §1.5; every pair ≥ 4.5:1 on card and inner panel)

    static let panelText = dynamic(0x151517, 0xF2F2F4, 0x000000, 0xFFFFFF)
    static let panelTextSecondary = dynamic(0x55545A, 0xA6A6AD, 0x3A393F, 0xC9C9CF)
    /// "–", meta lines, slider subtitles, chevrons and lock glyphs.
    static let panelTextTertiary = dynamic(0x6A6970, 0x98989F, 0x4A4950, 0xB5B5BB)

    // MARK: Controls

    /// The dark primary pill (R4, R6); light in dark mode.
    static let panelPrimary = dynamic(0x2B2A2F, 0xF2F2F4, 0x000000, 0xFFFFFF)
    static let panelOnPrimary = dynamic(0xFFFFFF, 0x151517, 0xFFFFFF, 0x000000)
    /// Toggle tint: near-black (R6, ST9); `panelAccent` in dark mode, where a near-white track
    /// would hide the white thumb (VISUAL11 C16).
    static let panelToggle = dynamic(0x2B2A2F, 0x4C82F7, 0x000000, 0x6E9BFA)
    /// The selected pill of a segmented track (R1); #636366 in dark mode.
    static let panelSegmentPill = dynamic(0xFFFFFF, 0x636366, 0xFFFFFF, 0x7C7C80)
    /// Outline chips and pills (R3, R5).
    static let panelChipBorder = dynamic(0xDFDFE1, 0x3A3A3C, 0xB9BBC0, 0x5A5A5F)

    // MARK: Floating bar (R4)

    static let panelFloat = dynamic(0x2B2A2F, 0x3A3A3C, 0x000000, 0x48484A)
    static let panelFloatSecondary = dynamic(0x4D4C51, 0x545458, 0x3A393F, 0x636366)
    static let panelOnFloat = dynamic(0xFFFFFF, 0xF2F2F4, 0xFFFFFF, 0xFFFFFF)
    /// The white Save pill on the floating bar and its label.
    static let panelFloatPrimary = dynamic(0xFFFFFF, 0xF2F2F4, 0xFFFFFF, 0xFFFFFF)
    static let panelOnFloatPrimary = dynamic(0x151517, 0x151517, 0x000000, 0x000000)

    // MARK: Accent (the one accent on all three pages, VISUAL11 C6)

    /// Checkbox fill, selected checkmarks, chip ✓ (graphics ≥ 3:1).
    static let panelAccent = dynamic(0x3769DE, 0x4C82F7, 0x2A56C0, 0x6E9BFA)
    /// Accent text: counts, links (≥ 4.5:1).
    static let panelAccentText = dynamic(0x2A63D3, 0x7FA7FA, 0x1D4DAE, 0xA3C1FC)
    /// A selected multi-select chip (R5) and its text.
    static let panelAccentTint = dynamic(0xEEF3FE, 0x1B2A47, 0xE1EAFD, 0x223558)
    static let panelAccentTintText = dynamic(0x2A5FCC, 0x8FB3FB, 0x1D4BA8, 0xAFCAFC)

    // MARK: Status

    /// The amber of R3's 「Redacted」 tag, darkened to 5.3:1 (VISUAL11 C8).
    static let panelWarningTint = dynamic(0xF7F0E1, 0x33270F, 0xF0E4CB, 0x3D2F13)
    static let panelWarningText = dynamic(0x7F5E1E, 0xF2C46B, 0x664A14, 0xF8D58F)
    /// The dot on a modified control (R4).
    static let panelChangedDot = dynamic(0xB97B26, 0xE5A84F, 0x94601A, 0xF0BC6A)

    // MARK: Checkboxes (R4)

    static let panelLockedFill = dynamic(0xD4D3D9, 0x48484A, 0xBFBEC5, 0x5A5A5E)
    static let panelLockedGlyph = dynamic(0x3D3C41, 0xE5E5EA, 0x1F1E22, 0xFFFFFF)
    static let panelCheckboxStroke = dynamic(0x8E8E93, 0x6C6C70, 0x5F5F64, 0x9A9AA0)

    // MARK: Tracks, fills and bars

    /// The empty part of a step slider and the track of a score bar (R1, R6).
    static let panelTrack = dynamic(0xCFCED3, 0x3A3A3C, 0xA9A8AE, 0x5A5A5E)
    /// The filled part of a fill-slider row, on `panelInner` (R7).
    static let panelFill = dynamic(0xE2E2E5, 0x3A3A3C, 0xC9C9CE, 0x4E4E52)
    /// The handle line of a fill-slider row.
    static let panelHandle = dynamic(0x3D3C41, 0xE5E5EA, 0x000000, 0xFFFFFF)
    /// CompareCard bars: the live version and the candidate (R1).
    static let panelScoreLive = dynamic(0x52525C, 0x8E8E93, 0x3A3A42, 0xAEAEB2)
    static let panelScoreCandidate = dynamic(0x18171C, 0xF2F2F4, 0x000000, 0xFFFFFF)
    /// The dark inline redaction chip of an event card (R3) and its label.
    static let panelRedaction = dynamic(0x1C1C1E, 0xE5E5EA, 0x000000, 0xFFFFFF)
    static let panelOnRedaction = dynamic(0xFFFFFF, 0x151517, 0xFFFFFF, 0x000000)
    /// The highlight behind replacement text in an event card (R3).
    static let panelHighlight = dynamic(0xE4E4E8, 0x3A3A3C, 0xD2D2D7, 0x4E4E52)
}

// MARK: - Radii (all continuous)

/// Panel radii (VISUAL11 §1.3). Capsules are used for every button, pill, chip, the segmented
/// track, status pills, the floating bar and the score bar.
enum PanelRadius {
    /// Cards (SPEC11 22–24).
    static let card: CGFloat = 22
    /// Inner panels, score cards, event cards (R1).
    static let inner: CGFloat = 16
    /// Rows nested in a card with 12 pt padding (fill-slider and menu rows): 22 − 12.
    static let nestedRow: CGFloat = 10
    /// Inline tint strips (callouts) and the step slider's hint backing.
    static let strip: CGFloat = 12
    /// Tags (R3).
    static let tag: CGFloat = 7
    /// A 22 pt checkbox (R4).
    static let checkbox: CGFloat = 6
    /// A 32 pt letter tile (R5).
    static let letterTile: CGFloat = 8
    /// A 36 pt card-header tile (R1).
    static let headerTile: CGFloat = 10

    static var cardShape: RoundedRectangle { RoundedRectangle(cornerRadius: card, style: .continuous) }
    static var innerShape: RoundedRectangle { RoundedRectangle(cornerRadius: inner, style: .continuous) }
    static var nestedRowShape: RoundedRectangle { RoundedRectangle(cornerRadius: nestedRow, style: .continuous) }
    static var stripShape: RoundedRectangle { RoundedRectangle(cornerRadius: strip, style: .continuous) }
}

// MARK: - Metrics

/// One spacing rhythm for every panel (VISUAL11 §1.2, SPEC11 §2.2): page margins 16/20 (the
/// screen-margin modifier), card padding 16, rows ≥ 52 with 12/14 vertical padding, section gaps
/// of 24, inset dividers.
enum PanelMetrics {
    /// Card content inset.
    static let cardPadding: CGFloat = Space.m
    /// A card of rows: rows bring their own vertical padding, the card adds this much.
    static let cardRowsInset: CGFloat = Space.xxs
    /// Header to first label, card or footnote to the next label, page blocks.
    static let sectionGap: CGFloat = Space.xl
    /// Label to card, card to footnote.
    static let labelToCard: CGFloat = Space.xs
    /// Related cards in one section.
    static let cardGap: CGFloat = Space.s
    /// A banner under the page header, and the space after it.
    static let bannerGap: CGFloat = Space.m

    static let rowMinHeight: CGFloat = 52
    /// Vertical row padding: one line / title with a description.
    static let rowPaddingSingle: CGFloat = Space.s
    static let rowPaddingDouble: CGFloat = 14
    /// Title to description.
    static let rowTextSpacing: CGFloat = Space.xxs
    /// Text column to trailing control.
    static let controlGap: CGFloat = Space.m

    /// Icon column (28) and its gap (12): text after an icon starts 56 from the card edge.
    static let iconColumn: CGFloat = 28
    static let iconGap: CGFloat = Space.s
    static var textAfterIcon: CGFloat { iconColumn + iconGap }

    static let minTapTarget: CGFloat = 44
    /// Pill buttons: regular and in-card large (R6, ST6).
    static let pillHeight: CGFloat = 44
    static let largePillHeight: CGFloat = 50
    /// Segmented track (36) with its selected pill at inset 3 (R1).
    static let segmentedHeight: CGFloat = 36
    static let segmentedInset: CGFloat = 3
    /// Filter pills: single-select (R3) and multi-select chips (R5).
    static let singleFilterHeight: CGFloat = 30
    static let multiFilterHeight: CGFloat = 32
    /// Status pills (R1) and tags (R3).
    static let statusPillHeight: CGFloat = 28
    static let tagHeight: CGFloat = 22
    /// Checkbox box (R4) in its 44 pt cell.
    static let checkbox: CGFloat = 22
    /// Letter tile (R5) and card-header tile (R1).
    static let letterTile: CGFloat = 32
    static let headerTile: CGFloat = 36
    /// The changed dot and its card-coloured ring (R4).
    static let changedDot: CGFloat = 8
    static let changedDotRing: CGFloat = 1.5
    /// The floating bar (R4): a 56 pt capsule, 16 pt from the sides, 12 pt above the tab bar.
    static let floatingBarHeight: CGFloat = 56
    static let floatingBarMargin: CGFloat = Space.m
    static let floatingBarBottom: CGFloat = Space.s
    /// Content clears the floating bar by this much.
    static let floatingBarClearance: CGFloat = Space.xl
    /// Score bars (R1) and step-slider tracks (R6).
    static let scoreBar: CGFloat = 6
    static let stepTrack: CGFloat = 4
    static let stepDot: CGFloat = 8
    static let stepKnob: CGFloat = 28
    /// Fill-slider rows (R7).
    static let fillRowHeight: CGFloat = 44
}

// MARK: - Motion

/// The panel motion vocabulary (VISUAL11 §2): the owner's own durations, springs without
/// bounce, nothing that loops. Under Reduce Motion every one of them becomes `reduced` (a short
/// fade) at the call site, while values and fingers still track.
enum PanelMotion {
    /// Press in: 100 ms to 0.97 (the speed test brief).
    static let pressIn = Animation.easeOut(duration: 0.10)
    static func press(_ pressed: Bool) -> Animation { pressed ? pressIn : Motion.pressOut }
    /// Changed glyphs cross-fade: counts, value labels.
    static let tick = Animation.easeOut(duration: 0.12)
    /// Checkmarks, the chip ✓ (scale 0.6 → 1), the changed dot (scale 0 → 1), fades on collapse.
    static let quick = Animation.easeOut(duration: quickDuration)
    static let quickDuration: TimeInterval = 0.16
    /// Values clearing a 2 pt blur, status swaps.
    static let grow = Animation.easeOut(duration: 0.20)
    /// A step slider snapping to its stop.
    static let snap = Animation.smooth(duration: 0.22)
    /// Disclosures: the bottom edge moves, new content clears a 2 pt blur.
    static let expand = Animation.smooth(duration: 0.26)
    /// The segmented and single-select pill sliding between items.
    static let glide = Animation.smooth(duration: 0.28)
    /// The floating bar and toasts: 16 pt offset plus opacity.
    static let float = Animation.smooth(duration: 0.30)
    /// Score bars filling from 0 on first appearance.
    static let fill = Animation.easeOut(duration: 0.50)
    /// The universal Reduce Motion substitute.
    static let reduced = Motion.reduced

    /// `animation`, or the reduced fade under Reduce Motion.
    static func adaptive(_ animation: Animation, _ reduceMotion: Bool) -> Animation {
        reduceMotion ? reduced : animation
    }

    /// `animation`, or nothing (a jump) under Reduce Motion: selection pills.
    static func selection(_ animation: Animation, _ reduceMotion: Bool) -> Animation? {
        reduceMotion ? nil : animation
    }

    /// The blur a revealed value clears (VISUAL11 `grow`, SPEC11 2 pt).
    static let revealBlur: CGFloat = 2
    /// The floating bar's entrance offset.
    static let floatOffset: CGFloat = 16
}

// MARK: - Surfaces

/// The panel card surface: fill, a 1 px hairline (1 pt under Increase Contrast) and, in light
/// mode only, two very soft shadows (VISUAL11 §1.4, C5). Dark mode and Increase Contrast keep
/// the hairline and drop the shadow. Content is clipped to the shape (row highlights), the
/// shadow is not.
private struct PanelSurfaceModifier<S: InsettableShape>: ViewModifier {
    let shape: S
    let fill: Color
    let elevated: Bool

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        let shadow = elevated && colorScheme == .light && contrast != .increased
        content
            .clipShape(shape)
            .background {
                shape
                    .fill(fill)
                    .shadow(color: .black.opacity(shadow ? 0.04 : 0), radius: 1.5, x: 0, y: 1)
                    .shadow(color: .black.opacity(shadow ? 0.04 : 0), radius: 12, x: 0, y: 6)
            }
            .cuvenHairlineRing(shape, color: CuvenColor.panelHairline)
    }
}

extension View {
    /// A panel card surface in `shape`: `panelCard` with a hairline and the light-mode shadow.
    func panelSurface<S: InsettableShape>(_ shape: S, fill: Color = CuvenColor.panelCard,
                                          elevated: Bool = true) -> some View {
        modifier(PanelSurfaceModifier(shape: shape, fill: fill, elevated: elevated))
    }

    /// A flat inner panel: `panelInner` in `shape`, no border, no shadow.
    func panelInset<S: Shape>(_ shape: S = PanelRadius.innerShape, fill: Color = CuvenColor.panelInner) -> some View {
        background(fill, in: shape)
    }
}

/// The 1 px panel divider (1 pt under Increase Contrast).
struct PanelDivider: View {
    var body: some View {
        Hairline(color: CuvenColor.panelHairline)
    }
}
