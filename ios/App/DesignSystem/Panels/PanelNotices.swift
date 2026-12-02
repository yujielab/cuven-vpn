import SwiftUI

// Notices of the Panels language:
// - PanelBanner: one unboxed banner under a page header that explains a page-wide state, such as
//   locked settings (ST10, M7); rows then show only a small lock instead of repeating it.
// - PanelStrip: an inline 12-radius tint strip with a leading symbol, the text and an optional
//   trailing action (VISUAL11 §3.1 callouts, M4).
// - PanelInfoButton: ⓘ opens a short anchored popover (M3); long explanations live there instead
//   of in a row's one-line description.

// MARK: - Banner

struct PanelBanner: View {
    enum Glyph: Hashable {
        case symbol(String)
        /// A small spinner for a short, self-resolving state (正在保存…).
        case progress
    }

    private let glyph: Glyph
    private let title: String?
    private let text: String
    private let actionTitle: String?
    private let actionImage: String?
    private let action: (() -> Void)?

    @ScaledMetric(relativeTo: .body) private var glyphFrame: CGFloat = 24

    init(_ text: String, title: String? = nil, glyph: Glyph = .symbol("lock.fill"),
         actionTitle: String? = nil, actionImage: String? = nil, action: (() -> Void)? = nil) {
        self.glyph = glyph
        self.title = title
        self.text = text
        self.actionTitle = actionTitle
        self.actionImage = actionImage
        self.action = action
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Group {
                switch glyph {
                case .symbol(let name):
                    Image(systemName: name)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .cuvenOpticalOffset(name, size: 17)
                case .progress:
                    ProgressView()
                        .controlSize(.small)
                }
            }
            .frame(width: min(glyphFrame, 32))
            .cuvenCenterOnFirstLine(of: title == nil ? .subheadline : .headline)
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Space.xxs) {
                if let title {
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(CuvenColor.panelText)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text(text)
                    .font(.subheadline)
                    .foregroundStyle(title == nil ? CuvenColor.panelText : CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let actionTitle, let action {
                    Button(action: action) {
                        PanelPillLabel(actionTitle, systemImage: actionImage)
                    }
                    .buttonStyle(PanelButtonStyle(kind: .grey))
                    .padding(.top, Space.xs)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Strip

struct PanelStrip: View {
    enum Tone: Hashable {
        case neutral, accent, warning, critical, success

        var fill: Color {
            switch self {
            case .neutral: CuvenColor.panelInner
            case .accent: CuvenColor.panelAccentTint
            case .warning: CuvenColor.panelWarningTint
            case .critical: CuvenColor.criticalBG
            case .success: CuvenColor.successBG
            }
        }

        var text: Color {
            switch self {
            case .neutral: CuvenColor.panelText
            case .accent: CuvenColor.panelAccentTintText
            case .warning: CuvenColor.panelWarningText
            case .critical: CuvenColor.criticalText
            case .success: CuvenColor.successText
            }
        }

        var symbol: String {
            switch self {
            case .neutral, .accent: "info.circle"
            case .warning: "exclamationmark.triangle"
            case .critical: "exclamationmark.circle"
            case .success: "checkmark.circle"
            }
        }
    }

    private let text: String
    private let detail: String?
    private let tone: Tone
    private let systemImage: String?
    private let actionTitle: String?
    private let action: (() -> Void)?

    @ScaledMetric(relativeTo: .subheadline) private var iconFrame: CGFloat = 20

    init(_ text: String, tone: Tone, detail: String? = nil, systemImage: String? = nil,
         actionTitle: String? = nil, action: (() -> Void)? = nil) {
        self.text = text
        self.detail = detail
        self.tone = tone
        self.systemImage = systemImage
        self.actionTitle = actionTitle
        self.action = action
    }

    var body: some View {
        let symbol = systemImage ?? tone.symbol
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: Space.s) {
                message(symbol)
                if actionTitle != nil {
                    actionButton
                }
            }
            VStack(alignment: .leading, spacing: Space.xs) {
                message(symbol)
                if actionTitle != nil {
                    actionButton
                        .padding(.leading, min(iconFrame, 28) + Space.xs)
                }
            }
        }
        .padding(.horizontal, Space.s)
        .padding(.vertical, Space.s - 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tone.fill, in: PanelRadius.stripShape)
        .accessibilityElement(children: .contain)
    }

    private func message(_ symbol: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            Image(systemName: symbol)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(tone.text)
                .frame(width: min(iconFrame, 28))
                .cuvenOpticalOffset(symbol, size: 15)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(text)
                    .font(.subheadline)
                    .foregroundStyle(tone.text)
                    .fixedSize(horizontal: false, vertical: true)
                if let detail {
                    Text(detail)
                        .font(.footnote)
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var actionButton: some View {
        if let actionTitle, let action {
            Button(action: action) {
                Text(actionTitle)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(tone.text)
                    .lineLimit(1)
                    .fixedSize()
                    .padding(.horizontal, Space.s)
                    .frame(minHeight: 30)
                    .background(tone.text.opacity(0.1), in: Capsule())
                    .contentShape(Rectangle().inset(by: -7))
            }
            .buttonStyle(PanelPressStyle())
        }
    }
}

// MARK: - Info button (M3)

/// ⓘ in tertiary with a 44 pt hit area; the explanation opens in an anchored popover that stays a
/// popover on iPhone.
struct PanelInfoButton: View {
    private let topic: String
    private let text: String

    @State private var shown = false

    init(_ topic: String, text: String) {
        self.topic = topic
        self.text = text
    }

    var body: some View {
        Button {
            shown = true
        } label: {
            Image(systemName: "info.circle")
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelTextTertiary)
                .contentShape(Rectangle().inset(by: -12))
        }
        .buttonStyle(PanelPressStyle())
        .accessibilityLabel("关于\(topic)")
        .accessibilityHint("显示说明")
        .popover(isPresented: $shown) {
            Text(text)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelText)
                .fixedSize(horizontal: false, vertical: true)
                .frame(idealWidth: 300, maxWidth: 320, alignment: .leading)
                .padding(Space.m)
                .presentationCompactAdaptation(.popover)
        }
    }
}

// MARK: - Status card

/// An 88 pt card that stands in for a section's content (VISUAL11 §3.2): a spinner and one line
/// while it loads, or a glyph, a title and one line when it cannot be shown.
struct PanelStatusCard: View {
    enum Glyph: Hashable {
        case progress
        case symbol(String)
    }

    private let glyph: Glyph
    private let title: String?
    private let text: String

    init(_ text: String, title: String? = nil, glyph: Glyph = .progress) {
        self.glyph = glyph
        self.title = title
        self.text = text
    }

    var body: some View {
        HStack(alignment: title == nil ? .center : .firstTextBaseline, spacing: Space.s) {
            switch glyph {
            case .progress:
                ProgressView()
            case .symbol(let name):
                Image(systemName: name)
                    .font(.body)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: Space.xxs) {
                if let title {
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(CuvenColor.panelText)
                }
                Text(text)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(PanelMetrics.cardPadding)
        .frame(maxWidth: .infinity, minHeight: 88, alignment: .leading)
        .panelSurface(PanelRadius.cardShape)
        .accessibilityElement(children: .combine)
    }
}
