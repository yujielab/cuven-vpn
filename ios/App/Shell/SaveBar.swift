import SwiftUI

/// Mounts the SaveBar at the bottom of a destination and all of its pushes, as a bottom safe-area
/// bar (`safeAreaBar` on iOS 26+, `safeAreaInset` on iOS 17–25): it sits 12 pt above the tab bar
/// on iPhone and at the bottom of the content column beside a vertical bar or the rail, and
/// scroll content is inset by the bar plus 24 pt so the last row stays reachable.
struct SaveBarHost: ViewModifier {
    func body(content: Content) -> some View {
        content.cuvenBottomBar(spacing: 0) {
            SaveBar()
        }
    }
}

/// The floating bar shown while the draft can be saved (SPEC11 §2.2): R4's dark capsule
/// (`UnsavedChangesBar`). Only the look changed; the semantics are the SaveBar's:
/// - it shows while `canSave`: staged VPN edits, a newly scanned code, or a paused auto-connect;
/// - the message counts the changed rows (「2 项未保存的更改」), or reads 「已暂停自动连接」 when
///   only the paused auto-connect can be saved;
/// - ✓ runs `save(connect: false)` with the controller's own title (「保存并重新连接」 while
///   connected: an always-on tunnel restarts with traffic blocked meanwhile);
/// - ↶ 放弃 asks first, then drops the draft (and a scanned code that was not saved).
/// Saving shows a spinner in the pill, then ✓, then the bar leaves (`float`). There is no modal
/// 「saved」 alert (VISUAL11 M17). Errors are shown by the screens' banners, not repeated here.
struct SaveBar: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var confirmsDiscard = false
    @State private var saveState = PanelSaveState.idle
    /// The title kept while the ✓ shows after a save, when `saveTitle` may already have changed.
    @State private var shownSaveTitle: String?

    var body: some View {
        ZStack {
            if vpn.canSave || saveState != .idle {
                UnsavedChangesBar(
                    message: messageText,
                    saveTitle: shownSaveTitle ?? vpn.saveTitle,
                    saveState: saveState,
                    showsDiscard: vpn.hasUnsavedChanges && saveState == .idle,
                    onDiscard: { confirmsDiscard = true },
                    onSave: save
                )
                .frame(maxWidth: Layout.readableWidth)
                .padding(.horizontal, PanelMetrics.floatingBarMargin)
                .padding(.top, PanelMetrics.floatingBarClearance)
                .padding(.bottom, PanelMetrics.floatingBarBottom)
                .transition(.panelFloat(reduceMotion))
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.float, reduceMotion), value: vpn.canSave || saveState != .idle)
        .sensoryFeedback(.success, trigger: saveState) { _, state in state == .saved }
        .confirmationDialog("放弃未保存的更改？", isPresented: $confirmsDiscard, titleVisibility: .visible) {
            Button("放弃更改", role: .destructive) {
                vpn.discardDraft()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("设置恢复为已保存的状态，扫描后还没保存的二维码也会被丢弃。")
        }
    }

    private var messageText: String {
        if saveState == .saved { return "已保存" }
        guard vpn.hasUnsavedChanges else { return "已暂停自动连接" }
        return SettingsChanges.message(count: vpn.settingsChanges.count)
    }

    private func save() {
        guard saveState == .idle else { return }
        shownSaveTitle = vpn.saveTitle
        withAnimation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion)) { saveState = .saving }
        Task {
            await vpn.save(connect: false)
            // Saved when nothing is left to save; otherwise the screen's banner shows the error
            // and the bar stays for another try.
            guard !vpn.canSave else {
                withAnimation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion)) { saveState = .idle }
                shownSaveTitle = nil
                return
            }
            withAnimation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion)) { saveState = .saved }
            try? await Task.sleep(nanoseconds: 700_000_000)
            withAnimation(PanelMotion.adaptive(PanelMotion.float, reduceMotion)) { saveState = .idle }
            shownSaveTitle = nil
        }
    }
}
