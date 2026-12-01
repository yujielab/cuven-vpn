import SwiftUI

/// The protection checklist (DESIGN-UI §2.2.6): one row per protection with an icon, a title, a
/// one-line detail and a StatusPill (glyph + text + tone). Put it inside a CuvenCard (header strip
/// 「保护」); the card draws the separators (K3 → K4). On first appear the glyphs draw with a 50 ms
/// stagger.
///
/// Row geometry (GUIDELINES-UI §2.3 "Checklist row"): min 52, 12 pt top and bottom; the symbol in
/// the 28 pt icon column on K2, baseline-aligned with the title's first line; title and detail
/// on K3; the pill on K4, centered on the title's first line (an annotation of the title, not of
/// the whole block).
struct ProtectionChecklist: View {
    struct Item: Identifiable, Equatable {
        let id: String
        let systemImage: String
        let title: String
        let detail: String
        let pill: String
        let tone: StatusTone
        let glyph: GlyphState
    }

    private let items: [Item]
    private let staggerOnAppear: Bool

    init(_ items: [Item], staggerOnAppear: Bool = true) {
        self.items = items
        self.staggerOnAppear = staggerOnAppear
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                ProtectionChecklistRow(item: item,
                                       glyphDelay: staggerOnAppear ? Double(index) * GlyphTiming.stagger : 0)
            }
        }
    }
}

private struct ProtectionChecklistRow: View {
    let item: ProtectionChecklist.Item
    let glyphDelay: Double

    @Environment(\.dynamicTypeSize) var dynamicTypeSize

    var body: some View {
        // At large text sizes the pill goes under the text (same identity: the glyph keeps its
        // drawing state).
        let stacked = dynamicTypeSize >= .xxxLarge
        let layout = stacked
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.xs))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: Space.s))
        HStack(alignment: .firstTextBaseline, spacing: Keyline.iconGap) {
            Image(systemName: item.systemImage)
                .font(.body)
                .foregroundStyle(CuvenColor.textSecondary)
                .cuvenIconColumn()
                .accessibilityHidden(true)
            layout {
                VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                    Text(item.title)
                        .cuvenFont(.rowTitle)
                        .foregroundStyle(CuvenColor.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(item.detail)
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                StatusPill(item.pill, tone: item.tone, glyph: item.glyph, glyphDelay: glyphDelay)
                    .cuvenCenterOnFirstLine(of: .body)
            }
        }
        .padding(.vertical, Layout.compactRowPaddingV)
        .frame(maxWidth: .infinity, minHeight: Layout.rowMinHeight, alignment: .leading)
        // VoiceOver: 「断网保护，始终开启，重连、重启和应用设置期间流量被阻断」.
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("\(item.title)，\(item.pill)"))
        .accessibilityValue(Text(item.detail))
        .cuvenCardRow(separatorInset: Keyline.textAfterIcon)
    }
}
