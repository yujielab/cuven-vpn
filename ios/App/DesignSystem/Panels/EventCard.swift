import SwiftUI

/// A run of an event card's content bubble (R3).
enum PanelEventSegment: Hashable {
    /// Plain text.
    case text(String)
    /// A dark inline chip standing in for hidden content (R3 「card number」).
    case redaction(String)
    /// Struck-through text followed by its highlighted replacement (R3 「overdue…」 → 「past due…」).
    case replacement(old: String, new: String)
}

/// One event: a title, a meta line, a tag, an optional content bubble and a footer with a
/// leading action, a trailing status and a grey ↶ pill.
struct PanelEvent: Identifiable {
    struct Action {
        let title: String
        let systemImage: String?
        let perform: () -> Void

        init(_ title: String, systemImage: String? = nil, perform: @escaping () -> Void) {
            self.title = title
            self.systemImage = systemImage
            self.perform = perform
        }
    }

    struct Status {
        let text: String
        let systemImage: String
        let tone: PanelStatusPill.Tone
    }

    let id: String
    let title: String
    /// 「v1 → v2 · 12:48」: tabular digits.
    let meta: String
    var tag: (text: String, style: PanelTag.Style)?
    var content: [PanelEventSegment] = []
    var leadingAction: Action?
    var status: Status?
    /// The grey ↶ pill (R3 Undo). Only on the event that can still be undone (VISUAL11 SD5).
    var undo: Action?
    /// A flat chip where a superseded event would have had ↶ (SD5).
    var settledNote: String?
}

/// The event card of R3: white, hairline, radius 16, padding 16; title (`.body` medium) over a
/// meta line, a tag on the right; a grey content bubble whose text wraps around inline redaction
/// chips and struck-through → highlighted replacements; a footer with a leading action, a status
/// with its glyph and a grey ↶ pill. Cards stack 12 pt apart (`PanelEventList`).
struct EventCard: View {
    let event: PanelEvent

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(event.title)
                        .font(.body.weight(.medium))
                        .foregroundStyle(CuvenColor.panelText)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(event.meta)
                        .font(.footnote.monospacedDigit())
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if let tag = event.tag {
                    PanelTag(tag.text, style: tag.style)
                }
            }
            .accessibilityElement(children: .combine)

            if !event.content.isEmpty {
                PanelEventBubble(segments: event.content)
            }

            if event.leadingAction != nil || event.status != nil || event.undo != nil || event.settledNote != nil {
                footer
            }
        }
        .padding(PanelMetrics.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelSurface(PanelRadius.innerShape, elevated: false)
    }

    private var footer: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Space.s) {
                leading
                Spacer(minLength: Space.xs)
                trailing
            }
            VStack(alignment: .leading, spacing: Space.xs) {
                leading
                HStack(spacing: Space.s) { trailing }
            }
        }
    }

    @ViewBuilder
    private var leading: some View {
        if let action = event.leadingAction {
            Button(action: action.perform) {
                HStack(spacing: 6) {
                    if let symbol = action.systemImage {
                        Image(systemName: symbol)
                            .font(.subheadline)
                            .accessibilityHidden(true)
                    }
                    Text(action.title)
                        .font(.subheadline)
                }
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .frame(minHeight: PanelMetrics.minTapTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(PanelPressStyle())
        }
    }

    @ViewBuilder
    private var trailing: some View {
        if let status = event.status {
            HStack(spacing: 6) {
                Image(systemName: status.systemImage)
                    .font(.footnote.weight(.semibold))
                    .frame(width: 22, height: 22)
                    .background(statusTint(status.tone), in: Circle())
                    .accessibilityHidden(true)
                Text(status.text)
                    .font(.subheadline.weight(.medium))
            }
            .foregroundStyle(statusText(status.tone))
            .accessibilityElement(children: .combine)
        }
        if let undo = event.undo {
            Button(action: undo.perform) {
                PanelPillLabel(undo.title, systemImage: undo.systemImage ?? "arrow.uturn.backward")
                    .font(.subheadline.weight(.semibold))
            }
            .buttonStyle(PanelButtonStyle(kind: .grey, height: 36))
            .contentShape(Rectangle().inset(by: -4))
        } else if let note = event.settledNote {
            Text(note)
                .font(.footnote)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .padding(.horizontal, Space.s - 2)
                .frame(minHeight: 28)
                .background(CuvenColor.panelInner, in: Capsule())
        }
    }

    private func statusTint(_ tone: PanelStatusPill.Tone) -> Color {
        switch tone {
        case .success: CuvenColor.successBG
        case .critical: CuvenColor.criticalBG
        case .warning: CuvenColor.panelWarningTint
        case .neutral: CuvenColor.panelInner
        }
    }

    private func statusText(_ tone: PanelStatusPill.Tone) -> Color {
        switch tone {
        case .success: CuvenColor.successText
        case .critical: CuvenColor.criticalText
        case .warning: CuvenColor.panelWarningText
        case .neutral: CuvenColor.panelText
        }
    }
}

/// The grey bubble: text laid out in word (Latin) and character (CJK) atoms, so inline chips and
/// highlights keep rounded ends and the text still wraps like prose. VoiceOver reads one element
/// with the redactions spoken as 「已隐去：…」.
struct PanelEventBubble: View {
    let segments: [PanelEventSegment]

    private enum Atom: Hashable {
        case text(String)
        case struck(String)
        case highlight(String)
        case chip(String)
    }

    var body: some View {
        PanelFlowLayout(spacing: 0, lineSpacing: Space.xxs) {
            ForEach(Array(atoms.enumerated()), id: \.offset) { _, atom in
                view(atom)
            }
        }
        .padding(.horizontal, Space.m)
        .padding(.vertical, Space.s)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelInset(PanelRadius.stripShape)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(spoken)
    }

    private var atoms: [Atom] {
        segments.flatMap { segment -> [Atom] in
            switch segment {
            case .text(let text):
                return PanelTextAtoms.atoms(text).map(Atom.text)
            case .redaction(let label):
                return [.chip(label)]
            case .replacement(let old, let new):
                return PanelTextAtoms.atoms(old).map(Atom.struck) + PanelTextAtoms.atoms(new).map(Atom.highlight)
            }
        }
    }

    @ViewBuilder
    private func view(_ atom: Atom) -> some View {
        switch atom {
        case .text(let text):
            Text(text)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelText)
                .fixedSize()
        case .struck(let text):
            Text(text)
                .font(.subheadline)
                .strikethrough(true, color: CuvenColor.panelTextTertiary)
                .foregroundStyle(CuvenColor.panelTextTertiary)
                .fixedSize()
        case .highlight(let text):
            Text(text)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelText)
                .fixedSize()
                .padding(.vertical, 1)
                .background(CuvenColor.panelHighlight)
        case .chip(let label):
            Text(label)
                .font(.footnote.weight(.medium))
                .foregroundStyle(CuvenColor.panelOnRedaction)
                .fixedSize()
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(CuvenColor.panelRedaction, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                .padding(.horizontal, 3)
        }
    }

    private var spoken: String {
        segments.map { segment in
            switch segment {
            case .text(let text): text
            case .redaction(let label): "（已隐去：\(label)）"
            case .replacement(let old, let new): "（原文：\(old)，改为：\(new)）"
            }
        }
        .joined()
    }
}

/// R3's list: an optional header (an icon tile, a title and a meta line) with single-select
/// filter pills on its right — under it when they do not fit — then event cards 12 pt apart, and
/// an empty state (VISUAL11 §3.2: 「还没有更新记录」 in an 88 pt card).
struct PanelEventList<Filter: Hashable>: View {
    private let title: String?
    private let subtitle: String?
    private let symbol: String?
    private let events: [PanelEvent]
    private let filters: [PanelPillItem<Filter>]
    @Binding private var filter: Filter
    private let emptyText: String

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(_ events: [PanelEvent], title: String? = nil, subtitle: String? = nil, symbol: String? = nil,
         filters: [PanelPillItem<Filter>], filter: Binding<Filter>, emptyText: String) {
        self.title = title
        self.subtitle = subtitle
        self.symbol = symbol
        self.events = events
        self.filters = filters
        _filter = filter
        self.emptyText = emptyText
    }

    var body: some View {
        VStack(alignment: .leading, spacing: PanelMetrics.cardGap) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .center, spacing: Space.s) {
                    header
                    Spacer(minLength: Space.xs)
                    pills.fixedSize()
                }
                VStack(alignment: .leading, spacing: Space.s) {
                    header
                    pills
                }
            }
            if events.isEmpty {
                Text(emptyText)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .frame(maxWidth: .infinity, minHeight: 88)
                    .panelSurface(PanelRadius.innerShape, elevated: false)
            } else {
                ForEach(events) { event in
                    EventCard(event: event)
                        .transition(.opacity)
                }
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: events.map(\.id))
    }

    @ViewBuilder
    private var header: some View {
        if title != nil || subtitle != nil {
            HStack(alignment: .center, spacing: Space.s) {
                if let symbol {
                    Image(systemName: symbol)
                        .font(.body.weight(.medium))
                        .foregroundStyle(CuvenColor.panelText)
                        .frame(width: PanelMetrics.headerTile, height: PanelMetrics.headerTile)
                        .background(CuvenColor.panelCard,
                                    in: RoundedRectangle(cornerRadius: PanelRadius.headerTile, style: .continuous))
                        .cuvenHairlineRing(RoundedRectangle(cornerRadius: PanelRadius.headerTile, style: .continuous),
                                           color: CuvenColor.panelHairline)
                        .accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 2) {
                    if let title {
                        Text(title)
                            .font(.headline)
                            .foregroundStyle(CuvenColor.panelText)
                    }
                    if let subtitle {
                        Text(subtitle)
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(.isHeader)
            }
        }
    }

    @ViewBuilder
    private var pills: some View {
        if !filters.isEmpty {
            SingleFilterPills("筛选", items: filters, selection: $filter)
        }
    }
}
