import SwiftUI

// Small marks of the Panels language: status pills (R1), tags (R3), checkboxes (R4), the changed
// dot (R4), the lock glyph (VISUAL11 M12) and the 「推荐」 / 「实验性」 badges (R6). Status is never
// colour alone: every pill and tag carries a word, every checkbox a shape.

// MARK: - Status pill (R1)

/// ✓ 通过 / ✕ 未通过, or custom text and tone: a 28 pt capsule in the tone's tint.
struct PanelStatusPill: View {
    enum Tone: Hashable {
        case success, critical, warning, neutral
    }

    private let text: String
    private let tone: Tone
    private let systemImage: String?

    @ScaledMetric(relativeTo: .subheadline) private var height: CGFloat = PanelMetrics.statusPillHeight

    init(_ text: String, tone: Tone, systemImage: String? = nil) {
        self.text = text
        self.tone = tone
        self.systemImage = systemImage
    }

    /// 「✓ 通过」 or 「✕ 未通过」.
    static func result(_ pass: Bool) -> PanelStatusPill {
        pass ? PanelStatusPill("通过", tone: .success, systemImage: "checkmark")
            : PanelStatusPill("未通过", tone: .critical, systemImage: "xmark")
    }

    var body: some View {
        HStack(spacing: Space.xxs) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.footnote.weight(.semibold))
                    .accessibilityHidden(true)
            }
            Text(text)
                .font(.subheadline.weight(.medium))
                .lineLimit(1)
                .fixedSize()
        }
        .foregroundStyle(foreground)
        .padding(.leading, systemImage == nil ? Space.s - 2 : Space.xs + 1)
        .padding(.trailing, Space.s - 2)
        .frame(minHeight: height)
        .background(background, in: Capsule())
        .accessibilityElement(children: .combine)
    }

    private var foreground: Color {
        switch tone {
        case .success: CuvenColor.successText
        case .critical: CuvenColor.criticalText
        case .warning: CuvenColor.panelWarningText
        case .neutral: CuvenColor.panelTextSecondary
        }
    }

    private var background: Color {
        switch tone {
        case .success: CuvenColor.successBG
        case .critical: CuvenColor.criticalBG
        case .warning: CuvenColor.panelWarningTint
        case .neutral: CuvenColor.panelInner
        }
    }
}

// MARK: - Tag (R3)

/// A 22 pt tag, radius 7: tinted (已启用, 已拒绝, 已回落, R3 「Redacted」) or outlined (已回退,
/// R3 「Rewritten」, 实验性).
struct PanelTag: View {
    enum Style: Hashable {
        case success, critical, warning, neutral, outline
    }

    private let text: String
    private let style: Style

    @ScaledMetric(relativeTo: .caption) private var height: CGFloat = PanelMetrics.tagHeight
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

    init(_ text: String, style: Style) {
        self.text = text
        self.style = style
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: PanelRadius.tag, style: .continuous)
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(foreground)
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, Space.xs)
            .frame(minHeight: height)
            .background(background, in: shape)
            .overlay {
                if style == .outline {
                    shape.strokeBorder(CuvenColor.panelChipBorder,
                                       lineWidth: max(1, HairlineMetrics.width(displayScale: displayScale, contrast: contrast)))
                }
            }
    }

    private var foreground: Color {
        switch style {
        case .success: CuvenColor.successText
        case .critical: CuvenColor.criticalText
        case .warning: CuvenColor.panelWarningText
        case .neutral, .outline: CuvenColor.panelTextSecondary
        }
    }

    private var background: Color {
        switch style {
        case .success: CuvenColor.successBG
        case .critical: CuvenColor.criticalBG
        case .warning: CuvenColor.panelWarningTint
        case .neutral: CuvenColor.panelInner
        case .outline: Color.clear
        }
    }
}

// MARK: - Badges after a row title (R6)

enum PanelBadge: Hashable {
    /// 「推荐」: caption semibold in secondary, no box (R6 「RECOMMENDED」).
    case recommended
    /// 「实验性」: an outline tag.
    case experimental

    var title: String {
        switch self {
        case .recommended: "推荐"
        case .experimental: "实验性"
        }
    }
}

struct PanelBadgeLabel: View {
    let badge: PanelBadge

    var body: some View {
        switch badge {
        case .recommended:
            Text(badge.title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .fixedSize()
        case .experimental:
            PanelTag(badge.title, style: .outline)
        }
    }
}

// MARK: - Checkbox (R4)

/// A 22 pt rounded box: blue with ✓ (on), blue with – (mixed), grey with a dark ✓ (enforced),
/// an empty 1.5 pt outline (off). Changes cross-fade in 160 ms.
struct PanelCheckbox: View {
    enum Mark: Hashable {
        case on, off, mixed, locked, lockedMixed
    }

    let state: Mark

    @ScaledMetric(relativeTo: .body) private var size: CGFloat = PanelMetrics.checkbox
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(_ state: Mark) {
        self.state = state
    }

    init(_ tri: TriState, locked: Bool) {
        switch (tri, locked) {
        case (.on, false): state = .on
        case (.on, true): state = .locked
        case (.mixed, false): state = .mixed
        case (.mixed, true): state = .lockedMixed
        case (.off, _): state = .off
        }
    }

    init(_ cell: MatrixCellState) {
        switch cell {
        case .on: state = .on
        case .off, .unavailable: state = .off
        case .locked: state = .locked
        }
    }

    var body: some View {
        let box = min(size, 30)
        let shape = RoundedRectangle(cornerRadius: PanelRadius.checkbox * box / PanelMetrics.checkbox, style: .continuous)
        ZStack {
            shape.fill(fill)
            if state == .off {
                shape.strokeBorder(CuvenColor.panelCheckboxStroke, lineWidth: 1.5)
            }
            if let glyph {
                Image(systemName: glyph)
                    .font(.system(size: box * 0.55, weight: .bold))
                    .foregroundStyle(glyphColor)
                    .transition(.opacity)
            }
        }
        .frame(width: box, height: box)
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: state)
        .accessibilityHidden(true)
    }

    private var fill: Color {
        switch state {
        case .on, .mixed: CuvenColor.panelAccent
        case .locked, .lockedMixed: CuvenColor.panelLockedFill
        case .off: Color.clear
        }
    }

    private var glyph: String? {
        switch state {
        case .on, .locked: "checkmark"
        case .mixed, .lockedMixed: "minus"
        case .off: nil
        }
    }

    private var glyphColor: Color {
        switch state {
        case .locked, .lockedMixed: CuvenColor.panelLockedGlyph
        default: Color.white
        }
    }

    /// VoiceOver's word for a state: 「已开启」, 「已强制」, 「部分开启」, 「未开启」.
    static func spoken(_ state: Mark) -> String {
        switch state {
        case .on: "已开启"
        case .off: "未开启"
        case .mixed: "部分开启"
        case .locked: "已强制"
        case .lockedMixed: "部分强制"
        }
    }
}

// MARK: - Changed dot (R4)

/// An 8 pt amber dot with a 1.5 pt card-coloured ring, at the top-right corner of a modified
/// control. It pops in (scale 0 → 1, 160 ms) and out the same way; only a fade under Reduce
/// Motion.
struct PanelChangedDot: View {
    let visible: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            if visible {
                Circle()
                    .fill(CuvenColor.panelChangedDot)
                    .frame(width: PanelMetrics.changedDot, height: PanelMetrics.changedDot)
                    .padding(PanelMetrics.changedDotRing)
                    .background(CuvenColor.panelCard, in: Circle())
                    .transition(reduceMotion ? .opacity : AnyTransition.scale(scale: 0.01).combined(with: .opacity))
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: visible)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

extension View {
    /// Puts the changed dot on this control's top-right corner, its centre just inside the
    /// corner (R4). Layout never changes.
    func panelChangedDot(_ visible: Bool) -> some View {
        overlay(alignment: .topTrailing) {
            PanelChangedDot(visible: visible)
                .offset(x: PanelMetrics.changedDot / 2, y: -PanelMetrics.changedDot / 2)
        }
    }
}

// MARK: - Lock glyph (M12)

/// The 13 pt tertiary lock that stands in for a locked control; the page's one banner says why.
struct PanelLockGlyph: View {
    var body: some View {
        Image(systemName: "lock.fill")
            .font(.footnote.weight(.semibold))
            .foregroundStyle(CuvenColor.panelTextTertiary)
            .cuvenOpticalOffset("lock.fill", size: 13)
            .accessibilityHidden(true)
    }
}
