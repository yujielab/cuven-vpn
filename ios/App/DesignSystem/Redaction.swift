import SwiftUI
import UIKit
import UniformTypeIdentifiers

// 录屏或镜像时隐藏 (DESIGN13 H3) and 「拷贝」 (H4) for the views. The rules are `RedactionPolicy` and
// `LocalCopy` (LocalHardening.swift).
//
// - A view that shows an address, a certificate or a domain reads `@SceneRedaction` and passes
//   the text through it (`value`, `domain`, `serverName`): while the scene is captured the text
//   itself is replaced, so nothing of it is drawn or spoken, and the layout keeps its rhythm.
// - `cuvenRedactionScope()` sits at the root of the window and of each sheet that shows such
//   text. It holds 「仍然显示」 for the current capture and asks before showing. Without a scope a
//   view hides while captured and offers nothing (fail closed).
// - `RedactionNotice` is the one strip per screen that says what is hidden and offers 「仍然显示」
//   (VISUAL11 M7: one page-level notice, never one per row).
// - `localCopyMenu(_:)` is the only way the app copies a value: a context menu whose 「拷贝」 puts
//   it on this device's pasteboard for 10 minutes (`LocalPasteboard`).

// MARK: - Environment

/// 「仍然显示」 of the nearest scope.
struct RedactionRevealAction {
    fileprivate let run: @MainActor () -> Void

    @MainActor func callAsFunction() { run() }
}

private struct RedactionRevealedKey: EnvironmentKey {
    static let defaultValue = false
}

private struct RedactionRevealKey: EnvironmentKey {
    static let defaultValue: RedactionRevealAction? = nil
}

extension EnvironmentValues {
    /// The user chose 「仍然显示」 for the current capture in the nearest scope.
    fileprivate(set) var cuvenRedactionRevealed: Bool {
        get { self[RedactionRevealedKey.self] }
        set { self[RedactionRevealedKey.self] = newValue }
    }

    /// Asks the nearest scope to show hidden text; nil outside a scope.
    fileprivate(set) var cuvenRedactionReveal: RedactionRevealAction? {
        get { self[RedactionRevealKey.self] }
        set { self[RedactionRevealKey.self] = newValue }
    }
}

/// The redaction in effect where a view is: hidden while its scene is recorded, mirrored or shown
/// over AirPlay, unless the user chose 「仍然显示」 for this capture.
@propertyWrapper
struct SceneRedaction: DynamicProperty {
    @Environment(\.isSceneCaptured) private var captured
    @Environment(\.cuvenRedactionRevealed) private var revealed

    init() {}

    var wrappedValue: RedactionPolicy {
        RedactionPolicy(captured: captured, revealed: revealed)
    }
}

// MARK: - Scope

extension View {
    /// Where 「仍然显示」 applies: the root of the window and of each sheet that shows hidden text.
    /// A sheet needs its own, because a confirmation can only be presented from the topmost
    /// presentation.
    func cuvenRedactionScope() -> some View {
        modifier(RedactionScope())
    }
}

private struct RedactionScope: ViewModifier {
    @Environment(\.isSceneCaptured) private var captured
    @State private var policy = RedactionPolicy(captured: false)
    @State private var asks = false

    func body(content: Content) -> some View {
        // Read against the live value, so a capture that starts is hidden from its first frame.
        let revealed = captured && policy.captured && policy.revealed
        return content
            .environment(\.cuvenRedactionRevealed, revealed)
            .environment(\.cuvenRedactionReveal, RedactionRevealAction { asks = true })
            .onChange(of: captured, initial: true) { _, now in
                policy = policy.capture(now)
                if !now { asks = false }
            }
            .confirmationDialog("仍然显示？", isPresented: $asks, titleVisibility: .visible) {
                Button("仍然显示") { policy = policy.revealing() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("屏幕正在录制或镜像，显示的内容会被录下。录制结束后会重新隐藏。")
            }
    }
}

// MARK: - Notice

/// The strip a screen shows while it hides something: what is hidden, and 「仍然显示」 when a
/// scope can show it. Nothing while the scene is not captured.
struct RedactionNotice: View {
    private let text: String

    @SceneRedaction private var redaction
    @Environment(\.cuvenRedactionReveal) private var reveal

    /// - Parameter hidden: what this screen hides, e.g. 「服务器地址和证书指纹」.
    init(hiding hidden: String) {
        text = "屏幕正在录制或镜像，\(hidden)已隐藏"
    }

    var body: some View {
        if redaction.hides {
            PanelStrip(text, tone: .neutral, systemImage: "eye.slash",
                       actionTitle: reveal == nil ? nil : "仍然显示",
                       action: reveal.map { reveal in { reveal() } })
                .transition(.opacity)
        }
    }
}

// MARK: - Covered content

extension View {
    /// Covers the view (the camera preview) while its scene hides: a black field with `text`.
    func cuvenCaptureCover(_ text: String) -> some View {
        modifier(CaptureCover(text: text))
    }
}

private struct CaptureCover: ViewModifier {
    let text: String

    @SceneRedaction private var redaction

    func body(content: Content) -> some View {
        content
            .overlay {
                ZStack {
                    if redaction.hides {
                        ZStack {
                            Color.black
                            VStack(spacing: Space.xs) {
                                Image(systemName: "eye.slash")
                                    .font(.title3)
                                    .accessibilityHidden(true)
                                Text(text)
                                    .font(.subheadline)
                                    .multilineTextAlignment(.center)
                            }
                            .foregroundStyle(Color.white.opacity(0.85))
                            .padding(Space.m)
                        }
                        .transition(.identity)
                        .accessibilityElement(children: .combine)
                    }
                }
                // Never animated: a half-faded cover would still show the preview.
                .transaction { $0.animation = nil }
            }
    }
}

// MARK: - 拷贝

/// The app's one writer to the pasteboard (D13-H4): this device only, never Universal Clipboard,
/// and gone after `LocalCopy.lifetime`.
enum LocalPasteboard {
    /// The options are literal so the privacy gate (H10) can read them.
    @MainActor
    static func copy(_ text: String, now: Date = Date()) {
        let copy = LocalCopy(text, now: now)
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: copy.text]],
            options: [.localOnly: true, .expirationDate: copy.expires]
        )
    }
}

extension View {
    /// A context menu with 「拷贝」 under the note 「只留在本机，10 分钟后清除」, and the same action
    /// for VoiceOver. It copies `text` itself, also while the screen hides it.
    func localCopyMenu(_ text: String) -> some View {
        modifier(LocalCopyMenu(text: text))
    }
}

private struct LocalCopyMenu: ViewModifier {
    let text: String

    @State private var copies = 0

    func body(content: Content) -> some View {
        content
            .contextMenu {
                Section(LocalCopy.note) {
                    Button {
                        copy()
                    } label: {
                        Label("拷贝", systemImage: "doc.on.doc")
                    }
                }
            }
            .accessibilityAction(named: "拷贝") { copy() }
            .sensoryFeedback(.success, trigger: copies)
    }

    @MainActor
    private func copy() {
        LocalPasteboard.copy(text)
        copies += 1
        UIAccessibility.post(notification: .announcement, argument: LocalCopy.announcement)
    }
}
