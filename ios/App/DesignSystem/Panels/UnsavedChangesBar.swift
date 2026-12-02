import SwiftUI

/// The save state the floating bar shows on its primary pill.
enum PanelSaveState: Equatable {
    case idle
    /// A spinner in place of the ✓.
    case saving
    /// The ✓ again, briefly, before the bar leaves.
    case saved
}

/// The dark floating capsule of R4 (「1 unsaved change · ↶ Discard · ✓ Save」): 56 pt tall, the
/// message on the left in white, a dark-grey ↶ pill and a white ✓ pill on the right, a soft
/// shadow (light) or a top rim (dark). When the pills do not fit on one line — long save titles,
/// accessibility text sizes — it becomes a rounded panel with the message over two full-width
/// pills.
///
/// The host animates the bar in and out with `PanelMotion.float` and `.panelFloatTransition`;
/// the message and its count cross-fade (`tick`); saving swaps the ✓ for a spinner and back.
/// VoiceOver hears the message when the bar appears.
struct UnsavedChangesBar: View {
    private let message: String
    private let saveTitle: String
    private let saveState: PanelSaveState
    private let showsDiscard: Bool
    private let onDiscard: () -> Void
    private let onSave: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    init(message: String, saveTitle: String, saveState: PanelSaveState = .idle, showsDiscard: Bool = true,
         onDiscard: @escaping () -> Void, onSave: @escaping () -> Void) {
        self.message = message
        self.saveTitle = saveTitle
        self.saveState = saveState
        self.showsDiscard = showsDiscard
        self.onDiscard = onDiscard
        self.onSave = onSave
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            capsule
            panel
        }
        .onAppear {
            UIAccessibility.post(notification: .announcement, argument: message)
        }
    }

    private var capsule: some View {
        HStack(spacing: Space.xs) {
            messageText
                .fixedSize()
            Spacer(minLength: Space.s)
            if showsDiscard {
                discardButton
                    .fixedSize()
            }
            saveButton
                .fixedSize()
        }
        .padding(.leading, Space.l)
        .padding(.trailing, 6)
        .frame(minHeight: PanelMetrics.floatingBarHeight)
        .background { surface(Capsule()) }
    }

    private var panel: some View {
        VStack(alignment: .leading, spacing: Space.s) {
            messageText
                .fixedSize(horizontal: false, vertical: true)
            saveButton
            if showsDiscard {
                discardButton
            }
        }
        .padding(Space.m)
        .background { surface(RoundedRectangle(cornerRadius: PanelRadius.card, style: .continuous)) }
    }

    private var messageText: some View {
        Text(message)
            .font(.body.weight(.medium))
            .monospacedDigit()
            .foregroundStyle(Color.white)
            .contentTransition(.opacity)
            .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: message)
    }

    private var discardButton: some View {
        Button(action: onDiscard) {
            PanelPillLabel("放弃", systemImage: "arrow.uturn.backward")
        }
        .buttonStyle(PanelButtonStyle(kind: .floatSecondary, fullWidth: true))
        .disabled(saveState != .idle)
    }

    private var saveButton: some View {
        Button(action: onSave) {
            HStack(spacing: 6) {
                ZStack {
                    if saveState == .saving {
                        ProgressView()
                            .controlSize(.small)
                            .tint(Color.black)
                            .transition(.opacity)
                    } else {
                        Image(systemName: "checkmark")
                            .font(.body.weight(.semibold))
                            .imageScale(.small)
                            .transition(reduceMotion ? .opacity : AnyTransition.scale(scale: 0.6).combined(with: .opacity))
                    }
                }
                .frame(width: 18)
                .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: saveState)
                .accessibilityHidden(true)
                Text(saveTitle)
            }
        }
        .buttonStyle(PanelButtonStyle(kind: .floatPrimary, fullWidth: true))
        .disabled(saveState != .idle)
        .accessibilityValue(saveState == .saving ? "正在保存" : "")
    }

    /// The bar's fill: `panelFloat` with a soft shadow (18 % light, 50 % dark, none under Increase
    /// Contrast) and, in dark mode, a 1 px white 12 % rim fading down from the top edge.
    private func surface<S: InsettableShape>(_ shape: S) -> some View {
        let dark = colorScheme == .dark
        return shape
            .fill(CuvenColor.panelFloat)
            .overlay {
                if dark {
                    shape.strokeBorder(
                        LinearGradient(colors: [Color.white.opacity(0.12), Color.white.opacity(0)],
                                       startPoint: .top, endPoint: .center),
                        lineWidth: 1
                    )
                }
            }
            .shadow(color: .black.opacity(contrast == .increased ? 0 : (dark ? 0.5 : 0.18)), radius: 16, x: 0, y: 8)
    }
}

extension AnyTransition {
    /// The floating bar's entrance and exit: 16 pt up with a fade (`float`), a fade under Reduce
    /// Motion.
    static func panelFloat(_ reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : AnyTransition.offset(y: PanelMotion.floatOffset).combined(with: .opacity)
    }
}
