import SwiftUI

/// The tile at the start of an `IconTileRow`: a letter (domains: never a favicon, which would be
/// a network fetch) or an SF Symbol.
enum PanelTile: Hashable {
    case letter(String)
    case symbol(String)
}

/// R5's row: a 32 pt hairline tile, the title over a subtitle on the 56 pt text keyline, and a
/// trailing value in tabular digits. Dividers between tile rows start at the text keyline.
struct IconTileRow<Trailing: View>: View {
    private let tile: PanelTile
    private let title: String
    private let subtitle: String?
    private let trailing: Trailing

    @ScaledMetric(relativeTo: .body) private var tileSize: CGFloat = PanelMetrics.letterTile

    init(_ title: String, subtitle: String? = nil, tile: PanelTile, @ViewBuilder trailing: () -> Trailing) {
        self.title = title
        self.subtitle = subtitle
        self.tile = tile
        self.trailing = trailing()
    }

    var body: some View {
        HStack(alignment: .center, spacing: PanelMetrics.iconGap) {
            tileView
                .frame(width: PanelMetrics.iconColumn)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.body)
                    .foregroundStyle(CuvenColor.panelText)
                    .lineLimit(2)
                    .truncationMode(.middle)
                if let subtitle {
                    Text(subtitle)
                        .font(.subheadline)
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            trailing
        }
        .padding(.vertical, subtitle == nil ? PanelMetrics.rowPaddingSingle : Space.s - 2)
        .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
        .panelRow(leadingInset: PanelMetrics.textAfterIcon)
    }

    private var tileView: some View {
        let size = min(tileSize, 40)
        let shape = RoundedRectangle(cornerRadius: PanelRadius.letterTile, style: .continuous)
        return Group {
            switch tile {
            case .letter(let letter):
                Text(verbatim: letter)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(CuvenColor.panelTextSecondary)
            case .symbol(let name):
                Image(systemName: name)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(CuvenColor.panelTextSecondary)
            }
        }
        .frame(width: size, height: size)
        .background(CuvenColor.panelCard, in: shape)
        .cuvenHairlineRing(shape, color: CuvenColor.panelHairline)
        .accessibilityHidden(true)
    }
}

extension IconTileRow where Trailing == EmptyView {
    init(_ title: String, subtitle: String? = nil, tile: PanelTile) {
        self.init(title, subtitle: subtitle, tile: tile) { EmptyView() }
    }
}

/// R5's 「+2 more deals」: 「+N 条更多」 on the text keyline.
struct PanelMoreRow: View {
    let text: String

    var body: some View {
        HStack(spacing: Space.xs) {
            Text(text)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelTextSecondary)
            Spacer(minLength: 0)
            PanelRowChevron(kind: .push)
        }
        .padding(.leading, PanelMetrics.textAfterIcon)
        .frame(maxWidth: .infinity, minHeight: PanelMetrics.minTapTarget, alignment: .leading)
        .panelRow(leadingInset: PanelMetrics.textAfterIcon)
    }
}

/// R6's footer: a meta line on the left, ✕ 取消 (a white pill with a hairline) and ✓ 保存 (the dark
/// pill with its shadow) on the right, both 44 pt. When they do not fit, the meta line goes above
/// two equal pills.
struct PanelActionFooter: View {
    private let meta: String?
    private let cancelTitle: String
    private let confirmTitle: String
    private let confirmImage: String
    private let confirmEnabled: Bool
    private let busy: Bool
    private let onCancel: () -> Void
    private let onConfirm: () -> Void

    init(meta: String? = nil, cancelTitle: String = "取消", confirmTitle: String = "保存",
         confirmImage: String = "checkmark", confirmEnabled: Bool = true, busy: Bool = false,
         onCancel: @escaping () -> Void, onConfirm: @escaping () -> Void) {
        self.meta = meta
        self.cancelTitle = cancelTitle
        self.confirmTitle = confirmTitle
        self.confirmImage = confirmImage
        self.confirmEnabled = confirmEnabled
        self.busy = busy
        self.onCancel = onCancel
        self.onConfirm = onConfirm
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Space.s) {
                metaText
                Spacer(minLength: Space.xs)
                cancel.fixedSize()
                confirm.fixedSize()
            }
            VStack(alignment: .leading, spacing: Space.s) {
                metaText
                HStack(spacing: Space.s) {
                    cancel
                    confirm
                }
            }
        }
    }

    @ViewBuilder
    private var metaText: some View {
        if let meta {
            Text(meta)
                .font(.footnote)
                .monospacedDigit()
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var cancel: some View {
        Button(action: onCancel) {
            PanelPillLabel(cancelTitle, systemImage: "xmark")
        }
        .buttonStyle(PanelButtonStyle(kind: .secondary, fullWidth: true))
        .keyboardShortcut(.escape, modifiers: [])
    }

    private var confirm: some View {
        Button(action: onConfirm) {
            if busy {
                ProgressView()
                    .tint(CuvenColor.panelOnPrimary)
            } else {
                PanelPillLabel(confirmTitle, systemImage: confirmImage)
            }
        }
        .buttonStyle(PanelButtonStyle(kind: .primary, fullWidth: true))
        .disabled(!confirmEnabled || busy)
    }
}
