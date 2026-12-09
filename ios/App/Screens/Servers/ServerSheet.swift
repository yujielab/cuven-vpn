import NetworkExtension
import SwiftUI

// The server sheet of 主屏幕 (APP.md): the server as a 64 pt row (letter tile, name, protocol, a
// blue ✓ while in use) that expands in place to its details, and, apart from everything else,
// 删除服务器. Server data only comes from QR codes, and scanning lives on 主屏幕 only (its toolbar
// and its empty state), so deleting is the only action here. The SaveBar sits at the bottom while
// a scanned code waits to be saved.

struct ServerSheet: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var expanded: ScanRole?
    @State private var confirmsDeletion = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: PageMetrics.sectionGap) {
                    header
                    if let server = vpn.server {
                        serverList(primary: server)
                    } else if vpn.loaded {
                        empty
                    }
                    if vpn.hasSavedConfiguration {
                        dangerCard
                    }
                }
                .padding(.top, Space.xs)
                .padding(.bottom, Space.x4)
                .frame(maxWidth: Layout.readableWidth, alignment: .leading)
                .frame(maxWidth: .infinity)
            }
            .cuvenScreenMargins()
            .background(PageColor.canvas.ignoresSafeArea())
            .navigationTitle("服务器")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
            .modifier(SaveBarHost())
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    // MARK: Header

    private var header: some View {
        let banner = ServerSheetBanner(loading: !vpn.loaded ? vpn.editBlockReason : nil, error: vpn.error)
        return VStack(alignment: .leading, spacing: Space.s) {
            HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
                Text("服务器")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(PageColor.text)
                    .accessibilityAddTraits(.isHeader)
                if count > 0 {
                    Text("\(count) 台")
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                }
            }
            Text("要换服务器，在主屏幕扫描新的二维码。")
                .font(.subheadline)
                .foregroundStyle(PageColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            if vpn.server != nil {
                RedactionNotice(hiding: "服务器地址和证书指纹")
            }
            if let loading = banner.loading {
                PageStrip(text: loading, tone: .neutral, systemImage: "hourglass")
                    .transition(.opacity)
            }
            if let error = banner.error {
                PageStrip(text: error, tone: .critical, systemImage: "xmark.octagon")
                    .accessibilityAddTraits(.updatesFrequently)
                    .transition(.opacity)
            }
        }
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: banner)
    }

    private var count: Int {
        vpn.server == nil ? 0 : 1
    }

    // MARK: List

    private func serverList(primary: ServerDetails) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            ServerSheetRow(server: primary, role: .primary, expanded: $expanded)
        }
        .pageCard(padding: nil)
        .animation(PageMotion.adaptive(PageMotion.expand, reduceMotion), value: expanded)
    }

    private var empty: some View {
        VStack(alignment: .leading, spacing: Space.m) {
            Text("还没有服务器。在主屏幕扫描二维码即可添加。")
                .font(.subheadline)
                .foregroundStyle(PageColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .pageCard()
    }

    // MARK: Danger

    /// Deleting is irreversible, so it lives in its own last card, away from every other control
    /// (GUIDELINES-UI §6.2), and is confirmed from the button itself.
    private var dangerCard: some View {
        VStack(alignment: .leading, spacing: Space.m) {
            VStack(alignment: .leading, spacing: Space.xxs) {
                Text("删除服务器")
                    .font(.body)
                    .foregroundStyle(PageColor.text)
                Text("移除 VPN 配置和这台设备上的全部密钥。")
                    .font(.subheadline)
                    .foregroundStyle(PageColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            VStack(alignment: .leading, spacing: Space.xs) {
                Button(role: .destructive) {
                    confirmsDeletion = true
                } label: {
                    PanelPillLabel("删除", systemImage: "trash")
                        .foregroundStyle(CuvenColor.criticalText)
                }
                .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
                .disabled(!vpn.canDelete)
                .accessibilityHint(vpn.deleteBlockReason ?? "")
                .confirmationDialog("删除服务器？", isPresented: $confirmsDeletion, titleVisibility: .visible) {
                    Button("删除", role: .destructive) {
                        Task {
                            await vpn.deleteConfiguration()
                            if !vpn.hasSavedConfiguration { dismiss() }
                        }
                    }
                    Button("取消", role: .cancel) {}
                } message: {
                    Text("无法撤销。之后再扫描同一个多设备二维码，会占用一个新的设备名额。")
                }
                if !vpn.canDelete, let reason = vpn.deleteBlockReason {
                    Text(reason)
                        .font(.footnote)
                        .foregroundStyle(PageColor.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityHidden(true)
                }
            }
        }
        .pageCard()
    }
}

/// What the header shows above the list.
private struct ServerSheetBanner: Equatable {
    /// Why nothing can change while the configuration is being read or could not be read.
    let loading: String?
    let error: String?
}

/// One server: a 64 pt row (tile, name, protocol, a tag, a ✓ on the one in use) that expands in
/// place to the details. Nothing shown is a secret: the endpoint, the
/// certificate fingerprint and the tunnel addresses are not.
private struct ServerSheetRow: View {
    let server: ServerDetails
    let role: ScanRole
    @Binding var expanded: ScanRole?

    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @SceneRedaction private var redaction

    private var isExpanded: Bool { expanded == role }

    private var shownName: String { redaction.serverName(server.displayName) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                expanded = isExpanded ? nil : role
            } label: {
                row
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isExpanded ? [.isSelected] : [])
            .accessibilityHint(isExpanded ? "收起详细信息" : "展开详细信息")
            if isExpanded {
                details
                    .transition(reduceMotion ? .opacity : .opacity.combined(with: .move(edge: .top)))
            }
        }
        .clipped()
    }

    private var row: some View {
        HStack(alignment: .center, spacing: Space.s) {
            ServerLetterTile(name: shownName == server.displayName ? shownName : "")
            VStack(alignment: .leading, spacing: Space.hair) {
                Text(shownName)
                    .font(.body)
                    .foregroundStyle(PageColor.text)
                    .fixedSize(horizontal: false, vertical: true)
                Text(server.protocolTitle)
                    .font(.subheadline)
                    .foregroundStyle(PageColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if let tag {
                ServerTag(tag)
            }
            if inUse {
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(PageColor.accent)
                    .accessibilityLabel("使用中")
            }
            Image(systemName: "chevron.down")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(PageColor.textTertiary)
                .rotationEffect(.degrees(isExpanded ? 180 : 0))
                .accessibilityHidden(true)
        }
        .padding(.horizontal, PageMetrics.cardPadding)
        .padding(.vertical, PageMetrics.rowPadding)
        .frame(minHeight: 64)
        .contentShape(Rectangle())
    }

    /// 待保存 for a primary that differs from the saved one (a new scan, or another saved protocol
    /// chosen in 协议).
    private var tag: ServerTag.Content? {
        if role == .primary, vpn.hasNewCredential || vpn.configuredProfile?.transport != server.transport {
            return ServerTag.Content(text: "待保存", tone: .warning)
        }
        return nil
    }

    /// The server the connected tunnel uses; while disconnected, the saved primary. Neither is
    /// claimed while the extension has not said which one it uses.
    private var inUse: Bool {
        guard tag == nil else { return false }
        guard vpn.status == .connected else { return role == .primary }
        guard !vpn.activeTransportUnknown else { return false }
        let active = vpn.activeTransport ?? (role == .primary ? server.transport : nil)
        return active == server.transport
    }

    // MARK: Details

    private var details: some View {
        VStack(alignment: .leading, spacing: 0) {
            PageValueRow("地址", value: redaction.value(server.endpoint))
                .localCopyMenu(server.endpoint)
            PageValueRow("端口", value: redaction.value(server.portText))
            PageValueRow(server.certificatePin != nil ? "证书指纹（SHA-256）" : "证书域名",
                         value: redaction.value(server.certificateDetail))
                .localCopyMenu(server.certificatePin ?? server.certificateDetail)
            if let addresses = server.tunnelAddressesText {
                PageValueRow("隧道地址", value: redaction.value(addresses))
                    .localCopyMenu(addresses)
            }
        }
        .padding(.leading, PageMetrics.cardPadding + PageMetrics.letterTile + Space.s)
        .padding(.trailing, PageMetrics.cardPadding)
        .padding(.bottom, PageMetrics.cardPadding)
    }
}
