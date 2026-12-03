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
/// shadow (light) or a top rim (dark). It keeps the first of these that fits the width:
/// 1. R4's capsule with both labelled pills (wide windows);
/// 2. the same capsule with ↶ as a 44 pt circle (phones, short save titles);
/// 3. a two-row card: the message with ↶ 放弃 on its right, then a full-width ✓ pill (long save
///    titles such as 「保存并重新连接」);
/// and at accessibility text sizes a panel with the message over two full-width pills.
///
/// The host animates the bar in and out with `PanelMotion.float` (`AnyTransition.panelFloat`);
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
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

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
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                panel
            } else {
                ViewThatFits(in: .horizontal) {
                    capsule(compactDiscard: false)
                    capsule(compactDiscard: true)
                    card
                }
            }
        }
        .onAppear {
            UIAccessibility.post(notification: .announcement, argument: message)
        }
    }

    private func capsule(compactDiscard: Bool) -> some View {
        HStack(spacing: Space.xs) {
            messageText
                .fixedSize()
            Spacer(minLength: Space.s)
            if showsDiscard {
                Group {
                    if compactDiscard {
                        discardCircle
                    } else {
                        discardButton
                    }
                }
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

    private var card: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            HStack(alignment: .center, spacing: Space.s) {
                messageText
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if showsDiscard {
                    Button(action: onDiscard) {
                        PanelPillLabel("放弃", systemImage: "arrow.uturn.backward")
                            .font(.subheadline.weight(.semibold))
                    }
                    .buttonStyle(PanelButtonStyle(kind: .floatSecondary, height: 36))
                    .fixedSize()
                    .contentShape(Rectangle().inset(by: -4))
                    .disabled(saveState != .idle)
                }
            }
            .padding(.leading, Space.xs)
            .frame(minHeight: PanelMetrics.minTapTarget)
            saveButton
        }
        .padding(6)
        .padding(.top, Space.xxs)
        .background { surface(RoundedRectangle(cornerRadius: PanelRadius.card + 6, style: .continuous)) }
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

    /// ↶ alone in a 44 pt dark-grey circle, for the phone-width capsule.
    private var discardCircle: some View {
        Button(action: onDiscard) {
            Image(systemName: "arrow.uturn.backward")
                .font(.body.weight(.semibold))
                .foregroundStyle(CuvenColor.panelOnFloat)
                .frame(width: PanelMetrics.minTapTarget, height: PanelMetrics.minTapTarget)
                .background(CuvenColor.panelFloatSecondary, in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(PanelPressStyle())
        .disabled(saveState != .idle)
        .accessibilityLabel("放弃")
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

    private func surface<S: InsettableShape>(_ shape: S) -> some View {
        PanelFloatSurface(shape: shape)
    }
}

/// The fill of the floating bar and of toasts (VISUAL11 §1.4): `panelFloat` with a soft shadow
/// (18 % light, 50 % dark, none under Increase Contrast) and, in dark mode, a 1 px white 12 % rim
/// fading down from the top edge.
struct PanelFloatSurface<S: InsettableShape>: View {
    let shape: S

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        let dark = colorScheme == .dark
        shape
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

// MARK: - Toast (VISUAL11 §3.2, M10)

/// What a toast says and offers: 「已启用 v2 · 下次连接生效」 with 「立即重新连接」.
struct PanelToastContent: Identifiable, Equatable {
    enum Tone: Equatable {
        case neutral
        /// Something did not happen: a warning glyph before the message, and the toast stays
        /// until it is closed or its action runs.
        case warning
    }

    let id = UUID()
    let message: String
    var actionTitle: String?
    var action: (() -> Void)?
    var tone: Tone

    init(_ message: String, tone: Tone = .neutral, actionTitle: String? = nil, action: (() -> Void)? = nil) {
        self.message = message
        self.tone = tone
        self.actionTitle = actionTitle
        self.action = action
    }

    /// A warning toast never leaves by itself.
    var dismissesItself: Bool { tone == .neutral }

    static func == (lhs: Self, rhs: Self) -> Bool { lhs.id == rhs.id }
}

/// The floating bar's dark capsule as a short-lived toast: the message in white and an optional
/// white pill. It enters and leaves with `float`, is announced, and dismisses itself after 4 s —
/// but not while VoiceOver runs, where it waits for the action or a tap on ✕. A warning toast
/// starts with a warning glyph and stays until it is closed or its action runs.
private struct PanelToastHost: ViewModifier {
    @Binding var toast: PanelToastContent?

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityVoiceOverEnabled) private var voiceOver

    /// The dark-mode warning text, which reads on the dark capsule in either scheme (8.6:1).
    private static let warningGlyph = Color(red: 0xF2 / 255, green: 0xC4 / 255, blue: 0x6B / 255)

    func body(content: Content) -> some View {
        content.cuvenBottomBar(spacing: 0) {
            ZStack {
                if let current = toast {
                    bar(current)
                        .transition(.panelFloat(reduceMotion))
                        .task(id: current.id) {
                            UIAccessibility.post(notification: .announcement, argument: current.message)
                            guard !voiceOver, current.dismissesItself else { return }
                            try? await Task.sleep(nanoseconds: 4_000_000_000)
                            if toast?.id == current.id { toast = nil }
                        }
                }
            }
            .animation(PanelMotion.adaptive(PanelMotion.float, reduceMotion), value: toast)
        }
    }

    private func bar(_ current: PanelToastContent) -> some View {
        HStack(spacing: Space.s) {
            if current.tone == .warning {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.body)
                    .foregroundStyle(Self.warningGlyph)
                    .accessibilityHidden(true)
            }
            Text(current.message)
                .font(.body.weight(.medium))
                .foregroundStyle(Color.white)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let title = current.actionTitle, let action = current.action {
                Button {
                    toast = nil
                    action()
                } label: {
                    Text(title)
                }
                .buttonStyle(PanelButtonStyle(kind: .floatPrimary))
                .fixedSize()
            }
            if voiceOver || current.actionTitle == nil || !current.dismissesItself {
                Button {
                    toast = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(Color.white.opacity(0.7))
                        .frame(width: PanelMetrics.minTapTarget, height: PanelMetrics.minTapTarget)
                        .contentShape(Rectangle())
                }
                .buttonStyle(PanelPressStyle())
                .accessibilityLabel("关闭")
            }
        }
        .padding(.leading, Space.l)
        .padding(.trailing, 6)
        .frame(minHeight: PanelMetrics.floatingBarHeight)
        .background {
            PanelFloatSurface(shape: RoundedRectangle(cornerRadius: PanelMetrics.floatingBarHeight / 2,
                                                      style: .continuous))
        }
        .frame(maxWidth: Layout.readableWidth)
        .padding(.horizontal, PanelMetrics.floatingBarMargin)
        .padding(.bottom, PanelMetrics.floatingBarBottom)
        .accessibilityElement(children: .contain)
    }
}

extension View {
    /// Shows `toast` floating above the bottom bar (VISUAL11 M10) until it times out, its action
    /// runs or it is closed.
    func panelToast(_ toast: Binding<PanelToastContent?>) -> some View {
        modifier(PanelToastHost(toast: toast))
    }
}
