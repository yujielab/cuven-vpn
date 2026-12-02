import SwiftUI

// The former 设置 building blocks (DESIGN-UI §2.4, SPEC-UI §8.9). 设置 and its pages now use the
// Panels language (DesignSystem/Panels, SPEC11 §2); these stay for the screens that still use
// them outside 设置 (诊断 uses SettingsPage and PageLead) until they adopt Panels too.

/// The page every 设置 screen uses: the canvas, one column of at most `Layout.readableWidth`
/// centered in the space the system bars or the rail leave, the page title (`cuvenPageTitle`) and
/// the scroll edge treatment. Top-level children are separated by the section gap.
struct SettingsPage<Content: View>: View {
    private let title: String
    private let content: Content

    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)) {
                content
            }
            .frame(maxWidth: Layout.readableWidth, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(.top, Layout.pageTop)
            .padding(.bottom, Space.xxl)
        }
        .cuvenScreenMargins()
        .background(CuvenColor.canvas.ignoresSafeArea())
        .cuvenPageTitle(title)
        // The SaveBar floats at the bottom of 设置 and its pushes.
        .cuvenSoftScrollEdges(bottom: true)
    }
}

/// The lead paragraph under a page title, on the content edge like the title.
struct PageLead: View {
    private let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .cuvenFont(.rowDetail)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A footnote under a card, on the text keyline like the section label above the card.
struct SettingsFootnote: View {
    private let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .cuvenFont(.caption)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Keyline.content)
    }
}

/// A note that belongs to the row above it, inside the same card: a caption, or a warning with
/// its symbol (never color alone).
struct CardNoteRow: View {
    private let text: String
    private let tone: StatusTone?

    init(_ text: String, tone: StatusTone? = nil) {
        self.text = text
        self.tone = tone
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            if let tone {
                Image(systemName: tone.symbol)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(tone.text)
                    .accessibilityHidden(true)
            }
            Text(text)
                .font(.footnote)
                .foregroundStyle(tone?.text ?? CuvenColor.textTertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, Space.s)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .cuvenCardRow()
    }
}

/// A choice in a picker card: title, description, an optional live note, the reason when it
/// cannot be chosen, and an accent checkmark on the trailing keyline (K4), centered on the text
/// block, when selected. The whole row is the button; a disabled row dims its text to 45 % and
/// shows the reason in the reason style.
struct OptionRow: View {
    private let title: String
    private let detail: String?
    private let note: String?
    private let reason: String?
    private let isSelected: Bool
    private let action: () -> Void

    @Environment(\.isEnabled) private var isEnabled

    init(title: String, detail: String? = nil, note: String? = nil, reason: String? = nil,
         isSelected: Bool, action: @escaping () -> Void) {
        self.title = title
        self.detail = detail
        self.note = note
        self.reason = reason
        self.isSelected = isSelected
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            HStack(alignment: .center, spacing: Layout.controlGap) {
                VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                    VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                        Text(title)
                            .cuvenFont(.rowTitle, color: CuvenColor.textPrimary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let detail, !detail.isEmpty {
                            Text(detail)
                                .cuvenFont(.rowDetail)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .opacity(isEnabled ? 1 : 0.45)
                    if let note {
                        Text(note)
                            .cuvenFont(.caption, color: CuvenColor.accentTintText)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if !isEnabled, let reason, !reason.isEmpty {
                        Text(reason)
                            .cuvenFont(.reason)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.top, Space.hair)
                    }
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)

                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(CuvenColor.accent)
                    .opacity(isSelected ? 1 : 0)
                    .accessibilityHidden(true)
            }
            .padding(.vertical, Layout.rowPaddingV)
            .frame(maxWidth: .infinity, minHeight: Layout.rowMinHeight, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(CuvenRowButtonStyle())
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityHint(!isEnabled ? (reason ?? "") : "")
        .cuvenCardRow()
    }
}

/// One choice of `OptionPickerView`.
struct PickerOption<Value: Hashable>: Identifiable {
    let value: Value
    let title: String
    let detail: String?
    let reason: String?

    var id: Value { value }

    init(_ value: Value, title: String, detail: String? = nil, reason: String? = nil) {
        self.value = value
        self.title = title
        self.detail = detail
        self.reason = reason
    }
}

extension View {
    /// The settings banner explains a lock that covers every VPN row, so the rows do not repeat it
    /// in a caption; VoiceOver still hears it as the row's hint.
    func settingsLockHint(_ reason: String?) -> some View {
        accessibilityHint(reason ?? "")
    }
}
