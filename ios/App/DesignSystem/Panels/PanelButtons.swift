import SwiftUI

// Pill buttons of the Panels language (R1, R3, R4, R6, ST6): every button is a capsule.
// - primary: the dark pill with a white label and icon (R6 ✓ Save), a small shadow in light mode;
// - secondary: a white pill with a hairline (R6 ✕ Cancel);
// - grey: a `panelInner` pill (R3 ↶ Undo, ↻ 恢复内置版本, 检查更新);
// - floatSecondary / floatPrimary: the dark-grey and white pills of the floating bar (R4).
// Pressing scales to 0.97 in 100 ms (none under Reduce Motion) and darkens at once; a disabled
// pill stays visible at 40 % (never hidden, VISUAL11 §6).

struct PanelButtonStyle: ButtonStyle {
    enum Kind: Hashable {
        case primary, secondary, grey, floatSecondary, floatPrimary
    }

    var kind: Kind
    var height: CGFloat = PanelMetrics.pillHeight
    /// Stretch to the available width (two equal footer pills, a full-width 检查更新).
    var fullWidth = false

    func makeBody(configuration: Configuration) -> some View {
        PanelButtonBody(configuration: configuration, kind: kind, height: height, fullWidth: fullWidth)
    }
}

private struct PanelButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let kind: PanelButtonStyle.Kind
    let height: CGFloat
    let fullWidth: Bool

    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.displayScale) private var displayScale

    var body: some View {
        let pressed = configuration.isPressed
        configuration.label
            .font(.body.weight(.semibold))
            .foregroundStyle(foreground)
            .lineLimit(2)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.l - 2)
            .padding(.vertical, Space.xs)
            .frame(maxWidth: fullWidth ? .infinity : nil, minHeight: height)
            .background {
                ZStack {
                    Capsule().fill(fill)
                    // Pressed: immediate, never animated (color changes are instant).
                    Capsule().fill(pressTint.opacity(pressed ? 1 : 0))
                }
                .shadow(color: .black.opacity(showsShadow ? 0.16 : 0), radius: 4, x: 0, y: 2)
                .transaction { $0.animation = nil }
            }
            .overlay {
                if kind == .secondary {
                    Capsule().strokeBorder(CuvenColor.panelHairline,
                                           lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
                }
            }
            .contentShape(Capsule())
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : PanelMotion.press(pressed), value: pressed)
            .opacity(isEnabled ? 1 : 0.4)
    }

    private var fill: Color {
        switch kind {
        case .primary: CuvenColor.panelPrimary
        case .secondary: CuvenColor.panelCard
        case .grey: CuvenColor.panelInner
        case .floatSecondary: CuvenColor.panelFloatSecondary
        case .floatPrimary: CuvenColor.panelFloatPrimary
        }
    }

    private var foreground: Color {
        switch kind {
        case .primary: CuvenColor.panelOnPrimary
        case .secondary, .grey: CuvenColor.panelText
        case .floatSecondary: CuvenColor.panelOnFloat
        case .floatPrimary: CuvenColor.panelOnFloatPrimary
        }
    }

    private var pressTint: Color {
        switch kind {
        // The dark pill lightens when pressed; in dark mode it is light and darkens.
        case .primary: colorScheme == .dark ? Color.black.opacity(0.10) : Color.white.opacity(0.14)
        case .floatSecondary: Color.white.opacity(0.12)
        default: Color.black.opacity(0.08)
        }
    }

    /// Only the primary pill casts a shadow, in light mode without Increase Contrast.
    private var showsShadow: Bool {
        kind == .primary && colorScheme == .light && contrast != .increased
    }
}

/// A pill's label: an optional semibold symbol 6 pt before the title (R4 ↶ Discard, ✓ Save).
struct PanelPillLabel: View {
    private let title: String
    private let systemImage: String?

    init(_ title: String, systemImage: String? = nil) {
        self.title = title
        self.systemImage = systemImage
    }

    var body: some View {
        HStack(spacing: 6) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.body.weight(.semibold))
                    .imageScale(.small)
                    .accessibilityHidden(true)
            }
            Text(title)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A plain press for custom controls (segments, chips, tiles): 0.97 in 100 ms, nothing under
/// Reduce Motion; the control draws its own selected and pressed fills.
struct PanelPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        PanelPressBody(configuration: configuration)
    }
}

private struct PanelPressBody: View {
    let configuration: ButtonStyleConfiguration
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        let pressed = configuration.isPressed
        configuration.label
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .opacity(pressed && reduceMotion ? 0.7 : 1)
            .animation(reduceMotion ? nil : PanelMotion.press(pressed), value: pressed)
            .opacity(isEnabled ? 1 : 0.4)
    }
}
