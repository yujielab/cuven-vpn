import SwiftUI

// Rows of a panel card (R1, R6, ST2, ST3, ST8): a primary label (`.body`), an optional one-line
// description (`.subheadline` secondary) 4 pt below, and a right-aligned value or control.
// Rows are at least 52 pt with 12 pt (one line) or 14 pt (two lines) vertical padding; at
// accessibility text sizes the control moves under the text. A changed dot marks a control whose
// value differs from what is saved; a lock glyph stands in for a control the page's banner says
// is locked.

/// How a row's control behaves.
enum PanelRowLock: Equatable {
    /// Editable.
    case none
    /// Briefly unavailable (saving, reading): the control stays and dims.
    case busy
    /// Locked for a reason the page's banner gives: the control is replaced by a small lock and
    /// the value stays at full opacity (ST10, M12).
    case locked
}

// MARK: - Text column

struct PanelRowText: View {
    let title: String
    var description: String?
    var badge: PanelBadge?
    var info: String?
    /// The description reads as a warning (amber) or as an error (red) instead of secondary.
    var descriptionTone: PanelStrip.Tone?
    /// An included row (ST8): the title in tertiary.
    var dimmed = false
    /// Hide the title and description from VoiceOver (the control carries them).
    var hidesTextFromAccessibility = false

    var body: some View {
        VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(title)
                    .font(.body)
                    .foregroundStyle(dimmed ? CuvenColor.panelTextTertiary : CuvenColor.panelText)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityHidden(hidesTextFromAccessibility)
                if let badge {
                    PanelBadgeLabel(badge: badge)
                        .cuvenCenterOnFirstLine(of: .body)
                        .accessibilityHidden(hidesTextFromAccessibility)
                }
                if let info {
                    PanelInfoButton(title, text: info)
                        .cuvenCenterOnFirstLine(of: .body)
                }
            }
            if let description, !description.isEmpty {
                Text(description)
                    .font(.subheadline)
                    .foregroundStyle(descriptionColor)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityHidden(hidesTextFromAccessibility)
            }
        }
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var descriptionColor: Color {
        switch descriptionTone {
        case .warning: CuvenColor.panelWarningText
        case .critical: CuvenColor.criticalText
        default: CuvenColor.panelTextSecondary
        }
    }
}

// MARK: - Row

/// The row frame: text leading, `trailing` on the trailing edge, the changed dot on the
/// trailing control's corner.
struct PanelRow<Trailing: View>: View {
    private let text: PanelRowText
    private let changed: Bool
    private let trailing: Trailing

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    init(_ text: PanelRowText, changed: Bool = false, @ViewBuilder trailing: () -> Trailing) {
        self.text = text
        self.changed = changed
        self.trailing = trailing()
    }

    var body: some View {
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.xs))
            : AnyLayout(HStackLayout(alignment: .center, spacing: PanelMetrics.controlGap))
        layout {
            text
            trailing
                .panelChangedDot(changed)
        }
        .padding(.vertical, text.description == nil ? PanelMetrics.rowPaddingSingle : PanelMetrics.rowPaddingDouble)
        .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
        .panelRow()
    }
}

extension PanelRow where Trailing == EmptyView {
    init(_ text: PanelRowText) {
        self.init(text) { EmptyView() }
    }
}

// MARK: - Trailing pieces

/// A value in `.body` secondary, with tabular digits.
struct PanelValueText: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.body)
            .foregroundStyle(CuvenColor.panelTextSecondary)
            .monospacedDigit()
            .multilineTextAlignment(.trailing)
            .lineLimit(2)
    }
}

/// A value and the lock that stands in for its control.
struct PanelLockedValue: View {
    let value: String?

    var body: some View {
        HStack(spacing: Space.xs) {
            if let value {
                PanelValueText(value)
            }
            PanelLockGlyph()
        }
    }
}

/// `chevron.up.chevron.down` (menu rows) or `chevron.right` (push rows), tertiary.
struct PanelRowChevron: View {
    enum Kind {
        case menu, push, external
    }

    let kind: Kind

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: kind == .menu ? 11 : 13, weight: .semibold))
            .foregroundStyle(CuvenColor.panelTextTertiary)
            .accessibilityHidden(true)
    }

    private var symbol: String {
        switch kind {
        case .menu: "chevron.up.chevron.down"
        case .push: "chevron.right"
        case .external: "arrow.up.forward"
        }
    }
}

// MARK: - Toggle row (R6)

/// A system toggle tinted near-black (accent blue in dark mode). VoiceOver focuses the toggle:
/// label = title, hint = description (and 「未保存的更改」 while the dot shows).
///
/// - `included`: the setting is enforced by another one (ST8): the title dims, the toggle shows
///   on and cannot change, and the reason is the sub-line.
/// - `lock == .locked`: the toggle is replaced by 「开」/「关」 and a small lock.
struct PanelToggleRow: View {
    private let title: String
    private let description: String?
    private let badge: PanelBadge?
    private let info: String?
    private let isOn: Binding<Bool>
    private let lock: PanelRowLock
    private let included: String?
    private let disabledReason: String?
    private let changed: Bool
    private let showsValueWhenLocked: Bool
    private let descriptionTone: PanelStrip.Tone?

    init(_ title: String, description: String? = nil, descriptionTone: PanelStrip.Tone? = nil,
         badge: PanelBadge? = nil, info: String? = nil,
         isOn: Binding<Bool>, lock: PanelRowLock = .none, included: String? = nil,
         disabledReason: String? = nil, changed: Bool = false, showsValueWhenLocked: Bool = true) {
        self.title = title
        self.description = description
        self.descriptionTone = descriptionTone
        self.badge = badge
        self.info = info
        self.isOn = isOn
        self.lock = lock
        self.included = included
        self.disabledReason = disabledReason
        self.changed = changed
        self.showsValueWhenLocked = showsValueWhenLocked
    }

    var body: some View {
        if let included {
            PanelRow(PanelRowText(title: title, description: included, badge: badge, dimmed: true,
                                  hidesTextFromAccessibility: true)) {
                Toggle(isOn: .constant(true)) { Text(title) }
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .tint(CuvenColor.panelToggle)
                    .disabled(true)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(title)
            .accessibilityValue("已开启，\(included.trimmingCharacters(in: CharacterSet(charactersIn: "。")))，不可更改")
        } else if lock == .locked {
            PanelRow(PanelRowText(title: title, description: disabledReason ?? description, badge: badge, info: info,
                                  descriptionTone: disabledReason == nil ? descriptionTone : nil),
                     changed: changed) {
                PanelLockedValue(value: showsValueWhenLocked ? (isOn.wrappedValue ? "开" : "关") : nil)
            }
            .accessibilityElement(children: .combine)
            .accessibilityHint("已锁定")
        } else {
            PanelRow(PanelRowText(title: title, description: disabledReason ?? description, badge: badge,
                                  info: info, descriptionTone: disabledReason == nil ? descriptionTone : nil,
                                  hidesTextFromAccessibility: true),
                     changed: changed) {
                Toggle(isOn: isOn) { Text(title) }
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .tint(CuvenColor.panelToggle)
                    .disabled(lock == .busy || disabledReason != nil)
                    .accessibilityHint(hint)
            }
        }
    }

    private var hint: String {
        var parts: [String] = []
        if changed { parts.append("未保存的更改。") }
        if let text = disabledReason ?? description { parts.append(text) }
        return parts.joined()
    }
}

// MARK: - Menu row (R7 「Style Floating ⌄」)

/// The whole row opens a system menu; the value and `chevron.up.chevron.down` sit on the
/// trailing edge. Locked: the value and a lock, no menu. Menu rows carry no ⓘ (a button cannot
/// sit inside the menu's label): their details live in the menu items' subtitles.
struct PanelMenuRow<MenuContent: View>: View {
    private let title: String
    private let description: String?
    private let value: String
    private let lock: PanelRowLock
    private let disabledReason: String?
    private let changed: Bool
    private let descriptionTone: PanelStrip.Tone?
    private let menu: MenuContent

    init(_ title: String, description: String? = nil, descriptionTone: PanelStrip.Tone? = nil, value: String,
         lock: PanelRowLock = .none, disabledReason: String? = nil, changed: Bool = false,
         @ViewBuilder menu: () -> MenuContent) {
        self.title = title
        self.description = description
        self.descriptionTone = descriptionTone
        self.value = value
        self.lock = lock
        self.disabledReason = disabledReason
        self.changed = changed
        self.menu = menu()
    }

    var body: some View {
        if lock == .locked || disabledReason != nil {
            PanelRow(PanelRowText(title: title, description: disabledReason ?? description,
                                  descriptionTone: disabledReason == nil ? descriptionTone : nil),
                     changed: changed) {
                if lock == .locked {
                    PanelLockedValue(value: value)
                } else {
                    PanelValueText(value)
                }
            }
            .accessibilityElement(children: .combine)
        } else {
            Menu {
                menu
            } label: {
                PanelRow(PanelRowText(title: title, description: description, descriptionTone: descriptionTone),
                         changed: changed) {
                    HStack(spacing: 6) {
                        PanelValueText(value)
                        PanelRowChevron(kind: .menu)
                    }
                }
            }
            .menuStyle(.button)
            .buttonStyle(PanelRowButtonStyle())
            // The label marks the row too; marking the menu as well keeps the dividers whether or
            // not the label's preference reaches the card (a duplicate is ignored).
            .panelRow()
            .disabled(lock == .busy)
            .accessibilityLabel(title)
            .accessibilityValue(value)
            .accessibilityHint(changed ? "未保存的更改。\(description ?? "")" : (description ?? ""))
        }
    }
}

// MARK: - Push row

/// A row that pushes a page: the value and `chevron.right`.
struct PanelLinkRow<Route: Hashable>: View {
    private let title: String
    private let description: String?
    private let value: String?
    private let valueTone: PanelStrip.Tone?
    private let route: Route
    private let changed: Bool

    /// - Parameter changed: the pushed page holds an unsaved change (the dot sits on the value).
    init(_ title: String, description: String? = nil, value: String? = nil,
         valueTone: PanelStrip.Tone? = nil, route: Route, changed: Bool = false) {
        self.title = title
        self.description = description
        self.value = value
        self.valueTone = valueTone
        self.route = route
        self.changed = changed
    }

    var body: some View {
        NavigationLink(value: route) {
            PanelRow(PanelRowText(title: title, description: description), changed: changed) {
                HStack(spacing: Space.xs) {
                    if let value {
                        Text(value)
                            .font(.body)
                            .foregroundStyle(valueColor)
                            .monospacedDigit()
                            .lineLimit(1)
                    }
                    PanelRowChevron(kind: .push)
                }
            }
        }
        .buttonStyle(PanelRowButtonStyle())
    }

    private var valueColor: Color {
        switch valueTone {
        case .warning: CuvenColor.panelWarningText
        case .critical: CuvenColor.criticalText
        default: CuvenColor.panelTextSecondary
        }
    }
}

// MARK: - Button row

/// A row that runs an action (opens iOS Settings, starts a scan): the value and a trailing glyph.
struct PanelButtonRow: View {
    private let title: String
    private let description: String?
    private let value: String?
    private let chevron: PanelRowChevron.Kind
    private let action: () -> Void

    init(_ title: String, description: String? = nil, value: String? = nil,
         chevron: PanelRowChevron.Kind = .push, action: @escaping () -> Void) {
        self.title = title
        self.description = description
        self.value = value
        self.chevron = chevron
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            PanelRow(PanelRowText(title: title, description: description)) {
                HStack(spacing: Space.xs) {
                    if let value {
                        PanelValueText(value)
                    }
                    PanelRowChevron(kind: chevron)
                }
            }
        }
        .buttonStyle(PanelRowButtonStyle())
    }
}

// MARK: - Option row (ST2)

/// A choice in a picker card: title (with an optional badge), a one-line description, an optional
/// live note and, when it cannot be chosen, the reason; a trailing accent ✓ only on the selected
/// row. The whole row is the button; VoiceOver reads it with the selected trait.
struct PanelOptionRow: View {
    private let title: String
    private let badge: PanelBadge?
    private let detail: String?
    private let note: String?
    private let reason: String?
    private let isSelected: Bool
    private let action: () -> Void

    @Environment(\.isEnabled) private var isEnabled

    init(_ title: String, badge: PanelBadge? = nil, detail: String? = nil, note: String? = nil,
         reason: String? = nil, isSelected: Bool, action: @escaping () -> Void) {
        self.title = title
        self.badge = badge
        self.detail = detail
        self.note = note
        self.reason = reason
        self.isSelected = isSelected
        self.action = action
    }

    var body: some View {
        Button(action: action) {
            HStack(alignment: .center, spacing: PanelMetrics.controlGap) {
                VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(title)
                            .font(.body)
                            .foregroundStyle(isEnabled ? CuvenColor.panelText : CuvenColor.panelTextTertiary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let badge {
                            PanelBadgeLabel(badge: badge)
                        }
                    }
                    if let text = isEnabled ? detail : (reason ?? detail), !text.isEmpty {
                        Text(text)
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let note {
                        Text(note)
                            .font(.footnote)
                            .foregroundStyle(CuvenColor.panelAccentText)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(CuvenColor.panelAccent)
                    .opacity(isSelected ? 1 : 0)
                    .accessibilityHidden(true)
            }
            .padding(.vertical, detail == nil ? PanelMetrics.rowPaddingSingle : PanelMetrics.rowPaddingDouble)
            .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(PanelRowButtonStyle())
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityHint(isEnabled ? "" : (reason ?? ""))
        .panelRow()
    }
}
