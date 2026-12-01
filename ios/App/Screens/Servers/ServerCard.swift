import NetworkExtension
import SwiftUI

// A server card on 服务器 (DESIGN-UI §2.3, amended by SPEC-UI §8.9): a Cloudflare-style card with
// a header strip (主服务器 / 备用服务器 plus a state pill), the server's identity in an icon row,
// value chips that say these values come from the QR code, one re-scan button, and a collapsible
// 详细信息 strip. Nothing shown here is a secret: the endpoint, the certificate fingerprint and the
// tunnel addresses are not.

struct ServerCard: View {
    let server: ServerDetails
    let role: ScanRole

    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @State private var showsDetails = false

    init(server: ServerDetails, role: ScanRole) {
        self.server = server
        self.role = role
    }

    var body: some View {
        CuvenCard(role == .primary ? "主服务器" : "备用服务器") {
            if let pill = statePill {
                StatusPill(pill.text, tone: pill.tone, glyph: pill.glyph)
            }
        } content: {
            VStack(alignment: .leading, spacing: Space.l) {
                identity
                rescan
            }
            .padding(.bottom, Layout.cardPaddingV)
            CardFooterStrip(isExpanded: $showsDetails) {
                Text("详细信息")
            } content: {
                details
            }
        }
    }

    // MARK: Identity

    /// An icon row (GUIDELINES-UI §2.1): the transport symbol in the icon column on K2,
    /// baseline-aligned with the name's first line; name, endpoint and chips on K3.
    private var identity: some View {
        HStack(alignment: .firstTextBaseline, spacing: Keyline.iconGap) {
            Image(systemName: server.iconName)
                .font(.title3)
                .foregroundStyle(CuvenColor.textSecondary)
                .cuvenIconColumn()
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                Text(server.displayName)
                    .cuvenFont(.cardTitle)
                    .foregroundStyle(CuvenColor.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
                Text(server.endpoint)
                    .cuvenFont(.mono, color: CuvenColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                ServerChipFlow(spacing: Space.xs) {
                    ValueChip(server.protocolTitle)
                    ValueChip(server.certificateTitle)
                    // These values are not switches: they change only with a new code.
                    ValueChip("由二维码决定")
                }
                .padding(.top, Layout.chipTopGap - Layout.rowTextSpacing)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: Re-scan

    private var rescanEnabled: Bool {
        role == .primary ? vpn.canEdit : vpn.canScanAlternate
    }

    private var rescanReason: String? {
        guard !rescanEnabled else { return nil }
        return role == .primary ? vpn.editBlockReason : vpn.alternateScanBlockReason
    }

    private var rescan: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            Button {
                router.scan(role)
            } label: {
                Label("重新扫描", systemImage: "arrow.clockwise")
            }
            .buttonStyle(CuvenOutlineButtonStyle(iconLeading: true))
            .disabled(!rescanEnabled)
            .accessibilityHint(rescanReason ?? (role == .primary
                ? "扫描新的二维码替换主服务器"
                : "扫描新的二维码替换备用服务器"))
            if let reason = rescanReason {
                Text(reason)
                    .cuvenFont(.reason)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityHidden(true)
            }
        }
    }

    // MARK: Details

    @ViewBuilder
    private var details: some View {
        KeyValueRow("端口", value: server.portText)
        ServerDetailRow(server.certificatePin != nil ? "证书指纹（SHA-256）" : "证书域名",
                        value: server.certificateDetail)
        if let addresses = server.tunnelAddressesText {
            ServerDetailRow("隧道地址", value: addresses)
        }
        if vpn.alternateServer != nil {
            fallbackRow
        }
    }

    /// 自动切换 is a property of the pair, chosen in Settings › 协议.
    private var fallbackRow: some View {
        let on = vpn.automaticFallback && vpn.hasAlternateTransport
        return VStack(alignment: .leading, spacing: Space.xxs) {
            HStack(alignment: .firstTextBaseline, spacing: Space.m) {
                Text("自动切换")
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.textSecondary)
                Spacer(minLength: Space.s)
                Text(on ? "已开启" : "未开启")
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.textPrimary)
            }
            .accessibilityElement(children: .combine)
            Button {
                router.show(.protocolPicker)
            } label: {
                Text("在“协议”中更改")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(CuvenColor.accent)
                    .frame(minHeight: Layout.minTapTarget, alignment: .leading)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .padding(.top, Layout.compactRowPaddingV)
        .frame(maxWidth: .infinity, alignment: .leading)
        .cuvenCardRow()
    }

    // MARK: State pill

    private struct PillModel {
        let text: String
        let tone: StatusTone
        let glyph: GlyphState
    }

    /// 待保存 for a primary that differs from the saved one (a new scan, or another saved
    /// protocol chosen in 协议); 当前使用 for the server the connected tunnel uses.
    private var statePill: PillModel? {
        if role == .primary,
           vpn.hasNewCredential || vpn.configuredProfile?.transport != server.transport {
            return PillModel(text: "待保存", tone: .warning, glyph: .progress(nil))
        }
        // Neither server is claimed while the extension has not said which one it uses.
        guard vpn.status == .connected, !vpn.activeTransportUnknown else { return nil }
        let active = vpn.activeTransport ?? (role == .primary ? server.transport : nil)
        guard active == server.transport else { return nil }
        return PillModel(text: "当前使用", tone: .success, glyph: .done)
    }
}

/// A detail with a machine value (fingerprint, addresses): key above a selectable monospaced
/// value, which may run over several lines.
private struct ServerDetailRow: View {
    let key: String
    let value: String

    init(_ key: String, value: String) {
        self.key = key
        self.value = value
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xxs) {
            Text(key)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(value)
                .cuvenFont(.mono, color: CuvenColor.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .padding(.vertical, Layout.compactRowPaddingV)
        .frame(maxWidth: .infinity, minHeight: Layout.minTapTarget, alignment: .leading)
        .accessibilityElement(children: .combine)
        .cuvenCardRow()
    }
}

/// Lays chips out in rows, left to right, wrapping to the next row when one does not fit. A chip
/// wider than the row wraps its own text.
struct ServerChipFlow: SwiftUI.Layout {
    var spacing: CGFloat

    init(spacing: CGFloat) {
        self.spacing = spacing
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(width: proposal.width, subviews: subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let frames = arrange(width: bounds.width, subviews: subviews).frames
        for (subview, frame) in zip(subviews, frames) {
            subview.place(at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                          anchor: .topLeading,
                          proposal: ProposedViewSize(width: frame.width, height: frame.height))
        }
    }

    private func arrange(width: CGFloat?, subviews: Subviews) -> (frames: [CGRect], size: CGSize) {
        let limit = width ?? .infinity
        var frames: [CGRect] = []
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var widest: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(ProposedViewSize(width: width, height: nil))
            if x > 0, x + size.width > limit {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            frames.append(CGRect(x: x, y: y, width: size.width, height: size.height))
            widest = max(widest, x + size.width)
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
        let height = frames.isEmpty ? 0 : y + rowHeight
        return (frames, CGSize(width: widest, height: height))
    }
}
