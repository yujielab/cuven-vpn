import SwiftUI

/// Mounts the SaveBar at the bottom of a destination (服务器, 设置) and all of its pushes. As a
/// safe-area inset it sits above the tab bar on iPhone and at the bottom of the content column
/// next to the rail, and scroll content is inset so the last row stays reachable.
struct SaveBarHost: ViewModifier {
    func body(content: Content) -> some View {
        content.safeAreaInset(edge: .bottom, spacing: 0) {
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
    /// large text) a rounded card with the buttons stacked.
    private var bar: some View {
        CuvenGlassContainer {
            ViewThatFits(in: .horizontal) {
                capsule
                card
            }
        }
        .frame(maxWidth: Layout.readableWidth)
        .padding(.horizontal, 16)
        .padding(.bottom, 8)
        .accessibilityElement(children: .contain)
    }

    private var capsule: some View {
        HStack(spacing: 12) {
            message
            Spacer(minLength: 8)
            if vpn.hasUnsavedChanges {
                discardButton
            }
            saveButton(singleLine: true)
        }
        .padding(.leading, 20)
        .padding(.trailing, 6)
        .padding(.vertical, 6)
        .cuvenGlass(in: Capsule())
    }

    private var card: some View {
        VStack(alignment: .leading, spacing: 12) {
            message
            saveButton(singleLine: false)
                .frame(maxWidth: .infinity)
            if vpn.hasUnsavedChanges {
                discardButton
                    .frame(maxWidth: .infinity)
            }
        }
        .padding(16)
        .cuvenGlass(in: RoundedRectangle(cornerRadius: Radius.card, style: .continuous))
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
        .padding(.horizontal, 4)
        .frame(minHeight: 44)
    }

    private func saveButton(singleLine: Bool) -> some View {
        Button {
            Task { await vpn.save(connect: false) }
        } label: {
            Text(vpn.saveTitle)
                .font(.body.weight(.semibold))
                .lineLimit(singleLine ? 1 : nil)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 6)
        }
        .buttonStyle(CuvenGlassButtonStyle(prominent: true))
    }
}
