import SwiftUI

/// The scanner's card while a multi-device code registers this device, and the outcome
/// (SPEC5 §12.5). It replaces the scanner's controls; the camera is stopped meanwhile.
struct DeviceRegistrationOverlay: View {
    let phase: DeviceRegistrationPhase
    let onCancel: () -> Void
    let onRetry: () -> Void
    let onBack: () -> Void

    @ScaledMetric(relativeTo: .title) private var glyphSize: CGFloat = 40
    @SceneRedaction private var redaction

    var body: some View {
        CuvenCard {
            VStack(spacing: Space.s) {
                // Decorative: the title carries the meaning.
                StatusGlyph(glyph, size: min(glyphSize, 56), tint: CuvenColor.textSecondary,
                            doneTint: CuvenColor.success)
                    .accessibilityHidden(true)
                Text(phase.title(redaction))
                    .cuvenFont(.rowTitle)
                    .foregroundStyle(CuvenColor.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                detail
                buttons
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
        }
        .accessibilityElement(children: .contain)
    }

    private var glyph: GlyphState {
        switch phase {
        case .registering: .progress(nil)
        case .registered: .done
        case .failed: .failed
        case .cancelled: .paused
        }
    }

    @ViewBuilder private var detail: some View {
        switch phase {
        case .registering:
            detailText("这台设备会生成自己的密钥并向服务器登记，私钥不会离开本机。")
        case .registered(_, let unchanged):
            if unchanged { detailText("配置未变化。") }
        case .failed(let message):
            Callout(message, tone: .critical)
                .multilineTextAlignment(.leading)
        case .cancelled:
            detailText("服务器可能已经完成登记；再次扫描同一个二维码不会占用新的名额。")
        }
    }

    @ViewBuilder private var buttons: some View {
        switch phase {
        case .registering:
            button("取消", prominent: false, action: onCancel)
        case .failed, .cancelled:
            VStack(spacing: Space.xs) {
                button("重试", prominent: true, action: onRetry)
                button("返回", prominent: false, action: onBack)
            }
        case .registered:
            // The sheet closes on its own.
            EmptyView()
        }
    }

    private func detailText(_ text: String) -> some View {
        Text(text)
            .cuvenFont(.rowDetail)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func button(_ title: String, prominent: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(CuvenGlassButtonStyle(prominent: prominent, fallbackMinHeight: Layout.minTapTarget))
    }
}
