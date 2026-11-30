import SwiftUI

/// The floating vertical rail used on regular width where the system draws no vertical bar.
/// A glass capsule holds a status glyph (information only, never a control), a hairline and the
/// four destinations. The selection is a tinted glass circle that morphs from item to item
/// (`glassEffectID` on iOS 26+, matched geometry before that).
struct FloatingRail: View {
    @Binding private var selection: Destination
    private let status: GlyphState
    private let statusLabel: String

    @Namespace private var selectionSpace
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(selection: Binding<Destination>, status: GlyphState, statusLabel: String) {
        _selection = selection
        self.status = status
        self.statusLabel = statusLabel
    }

    var body: some View {
        CuvenGlassContainer {
            VStack(spacing: 4) {
                statusBadge
                Rectangle()
                    .fill(CuvenColor.hairline)
                    .frame(width: 28, height: 1)
                    .padding(.vertical, 6)
                    .accessibilityHidden(true)
                ForEach(Destination.allCases) { destination in
                    item(destination)
                }
            }
            .padding(.vertical, 10)
            .frame(width: Layout.railWidth)
            .cuvenGlass(in: Capsule(), interactive: true)
            // Also glides when a screen changes the selection (for example 保护状态 → 监控).
            .animation(reduceMotion ? nil : Motion.snappy, value: selection)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("导航")
    }

    private var statusBadge: some View {
        StatusGlyph(status, size: 16, doneTint: CuvenColor.success)
            .frame(width: Layout.railItem, height: 36)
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
                .font(.system(size: 20, weight: isSelected ? .semibold : .regular))
                .foregroundStyle(isSelected ? CuvenColor.accent : CuvenColor.textSecondary)
                .frame(width: Layout.railItem, height: Layout.railItem)
                .background {
                    if isSelected {
                        Color.clear
                            .cuvenGlass(in: Circle(), interactive: true, tint: CuvenColor.accent.opacity(0.18))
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
