import SwiftUI

/// Mounts the SaveBar at the bottom of a destination (服务器, 设置) and all of its pushes, as a
/// bottom safe-area bar (`safeAreaBar` on iOS 26+, `safeAreaInset` on iOS 17–25): it sits above
/// the tab bar on iPhone and at the bottom of the content column beside a vertical bar or the
/// rail, and scroll content is inset so the last row stays reachable.
struct SaveBarHost: ViewModifier {
    func body(content: Content) -> some View {
        content.cuvenBottomBar(spacing: 0) {
            SaveBar()
        }
    }
}

/// A floating glass capsule shown while the draft can be saved. The 连接 destination does not
/// use it: its main button already reads 保存并连接. Errors are shown by the screens' banners,
/// not repeated here.
struct SaveBar: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var confirmsDiscard = false

    var body: some View {
        ZStack {
            if vpn.canSave {
                bar
                    .transition(
                        reduceMotion
                            ? AnyTransition.opacity
                            : AnyTransition.move(edge: .bottom).combined(with: .opacity)
                    )
            }
        }
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: vpn.canSave)
        .confirmationDialog("放弃未保存的更改？", isPresented: $confirmsDiscard, titleVisibility: .visible) {
            Button("放弃更改", role: .destructive) {
                vpn.discardDraft()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("设置恢复为已保存的状态，扫描后还没保存的二维码也会被丢弃。")
        }
    }

    /// One capsule when everything fits on a line; otherwise (long save titles, narrow windows,
    /// large text) a rounded card with the buttons stacked. 16 pt from the safe edges, as wide as
    /// the content column at most.
    private var bar: some View {
        CuvenGlassContainer {
            ViewThatFits(in: .horizontal) {
                capsule
                card
            }
        }
        .frame(maxWidth: Layout.readableWidth)
        .padding(.horizontal, Layout.floatingMargin)
        .padding(.bottom, Space.xs)
        .accessibilityElement(children: .contain)
    }

    /// 56 pt: the message 16 pt from the capsule's edge, the 44 pt save button at inset 6, so the
    /// two capsules are concentric (r 22 = 28 − 6).
    private var capsule: some View {
        HStack(spacing: Space.s) {
            message
            Spacer(minLength: Space.xs)
            if vpn.hasUnsavedChanges {
                discardButton
            }
            saveButton(singleLine: true)
        }
        .padding(.leading, Layout.saveBarTextInset)
        .padding(.trailing, Layout.saveBarButtonInset)
        .padding(.vertical, Layout.saveBarButtonInset)
        .frame(minHeight: Layout.saveBarHeight)
        .cuvenGlass(in: Capsule())
    }

    private var card: some View {
        VStack(alignment: .leading, spacing: Space.s) {
            message
            saveButton(singleLine: false)
                .frame(maxWidth: .infinity)
            if vpn.hasUnsavedChanges {
                discardButton
                    .frame(maxWidth: .infinity)
            }
        }
        .padding(Layout.cardPaddingH)
        .cuvenGlass(in: Radius.cardShape)
    }

    private var message: some View {
        Text(messageText)
            .font(.subheadline.weight(.medium))
            .foregroundStyle(CuvenColor.textPrimary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var messageText: String {
        vpn.hasUnsavedChanges ? "有未保存的更改" : "已暂停自动连接"
    }

    private var discardButton: some View {
        Button("放弃") {
            confirmsDiscard = true
        }
        .font(.body.weight(.semibold))
        .buttonStyle(.borderless)
        .tint(CuvenColor.textSecondary)
        .padding(.horizontal, Space.xxs)
        .frame(minHeight: Layout.minTapTarget)
    }

    private func saveButton(singleLine: Bool) -> some View {
        Button {
            Task { await vpn.save(connect: false) }
        } label: {
            Text(vpn.saveTitle)
                .font(.body.weight(.semibold))
                .lineLimit(singleLine ? 1 : nil)
                .multilineTextAlignment(.center)
                .padding(.horizontal, Layout.saveBarButtonInset)
        }
        .buttonStyle(CuvenGlassButtonStyle(prominent: true, fallbackMinHeight: Layout.minTapTarget))
    }
}
