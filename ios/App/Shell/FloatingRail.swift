import SwiftUI

/// The floating vertical rail, used only on regular width where the system says it draws no
/// vertical bar (iOS 27.1+, `toolbarVerticalEdge == nil`); RootView hides the system tab bar
/// there. A 72 pt glass capsule holds a status glyph (information only, never a control), a
/// hairline and the three destinations as 52 pt circles at inset 10, so the selection circle is
/// concentric with the capsule. The selection is a tinted glass circle that morphs from item to
/// item (`glassEffectID` on iOS 26+, matched geometry before that); the selected symbol is
/// filled.
struct FloatingRail: View {
    @Binding private var selection: Destination
    private let status: GlyphState
    private let statusLabel: String

    @Namespace private var selectionSpace
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// The status glyph: 16 pt, scaled with the text size up to `Layout.railGlyphCap` (the items
    /// keep their size; the large content viewer shows them enlarged).
    @ScaledMetric(relativeTo: .body) private var glyphSize: CGFloat = Layout.railGlyphSize

    init(selection: Binding<Destination>, status: GlyphState, statusLabel: String) {
        _selection = selection
        self.status = status
        self.statusLabel = statusLabel
    }

    var body: some View {
        CuvenGlassContainer {
            VStack(spacing: Layout.railItemSpacing) {
                statusBadge
                Hairline()
                    .frame(width: Layout.railDividerWidth)
                    .padding(.vertical, Layout.railDividerInset)
                ForEach(Destination.allCases) { destination in
                    item(destination)
                }
            }
            .padding(.vertical, Layout.railInset)
            .frame(width: Layout.railWidth)
            .cuvenGlass(in: Capsule(), interactive: true)
            // Also glides when a screen changes the selection (for example 查看诊断 → 诊断与安全).
            .animation(reduceMotion ? nil : Motion.snappy, value: selection)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("导航")
    }

    private var statusBadge: some View {
        StatusGlyph(status, size: min(glyphSize, Layout.railGlyphCap), doneTint: CuvenColor.success)
            .frame(width: Layout.railItem, height: Layout.railStatusHeight)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("连接状态")
            .accessibilityValue(statusLabel)
            .help(statusLabel)
    }

    private func item(_ destination: Destination) -> some View {
        let isSelected = destination == selection
        return Button {
            withAnimation(reduceMotion ? nil : Motion.snappy) {
                selection = destination
            }
        } label: {
            Image(systemName: destination.systemImage)
                .font(.system(size: Layout.railSymbolSize))
                .symbolVariant(isSelected ? .fill : .none)
                .foregroundStyle(isSelected ? PageColor.accent : CuvenColor.textSecondary)
                .cuvenOpticalOffset(destination.systemImage, size: Layout.railSymbolSize)
                .frame(width: Layout.railItem, height: Layout.railItem)
                .background {
                    if isSelected {
                        Color.clear
                            .cuvenGlass(in: Circle(), interactive: true, tint: PageColor.accent.opacity(0.18))
                            .cuvenGlassID("rail.selection", in: selectionSpace)
                    }
                }
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .hoverEffect(.highlight)
        .keyboardShortcut(destination.keyEquivalent, modifiers: .command)
        .help(destination.title)
        .accessibilityLabel(destination.title)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityShowsLargeContentViewer {
            Label(destination.title, systemImage: destination.systemImage)
        }
    }
}
