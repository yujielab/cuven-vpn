import NetworkExtension
import SwiftUI

// The server sheet of 主屏幕 (SPEC11 §1, VISUAL11 §3.1 H7/M2): what the former 服务器 tab held, in
// one grouped card — the primary and the alternate server as 64 pt rows (letter tile, name, role
// and protocol, a blue ✓ on the one in use), each expanding in place to its details and its own
// 重新扫描; the slot for adding an alternate; 扫描二维码 as a grey pill; and, apart from
// everything else, 删除配置和密钥. Server data only ever comes from QR codes, so scanning again
// and deleting everything are the only actions. The SaveBar sits at the bottom while a scanned
// code waits to be saved.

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
                        scanPill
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
            Text("服务器信息只来自二维码。更换服务器或更新密钥时，重新扫描即可。")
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
        (vpn.server == nil ? 0 : 1) + (vpn.alternateServer == nil ? 0 : 1)
    }

    // MARK: List

    private func serverList(primary: ServerDetails) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            ServerSheetRow(server: primary, role: .primary, expanded: $expanded)
            if let alternate = vpn.alternateServer {
                PageDivider(leading: PageMetrics.cardPadding + PageMetrics.letterTile + Space.s)
                ServerSheetRow(server: alternate, role: .alternate, expanded: $expanded)
            } else if vpn.hasSavedConfiguration {
                PageDivider(leading: PageMetrics.cardPadding + PageMetrics.letterTile + Space.s)
                addAlternateRow
            }
        }
        .pageCard(padding: nil)
        .animation(PageMotion.adaptive(PageMotion.expand, reduceMotion), value: expanded)
    }

    /// 添加备用服务器: scan another protocol's code; disabled with the reason under it.
    private var addAlternateRow: some View {
        let reason = vpn.canScanAlternate ? nil : vpn.alternateScanBlockReason
        return Button {
            router.scan(.alternate)
        } label: {
            HStack(alignment: .center, spacing: Space.s) {
                ServerLetterTile(name: "", systemImage: "plus")
                VStack(alignment: .leading, spacing: Space.hair) {
                    Text("添加备用服务器")
                        .font(.body)
                        .foregroundStyle(PageColor.text)
                    Text(reason ?? "所在网络阻断当前协议时，可以自动切换到另一种协议。")
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, PageMetrics.cardPadding)
            .padding(.vertical, PageMetrics.rowPadding)
            .frame(minHeight: 64)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!vpn.canScanAlternate)
        .accessibilityHint(reason ?? "扫描另一种协议的二维码")
    }

    /// 扫描二维码 as a grey pill at the end of the list (it also stays in 主屏幕's toolbar).
    private var scanPill: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            Button {
                router.scan(.primary)
            } label: {
                PanelPillLabel("扫描二维码", systemImage: "qrcode.viewfinder")
            }
            .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight))
            .disabled(!vpn.canEdit)
            .accessibilityHint(vpn.editBlockReason ?? "扫描新的二维码替换主服务器")
            if !vpn.canEdit, let reason = vpn.editBlockReason {
                Text(reason)
                    .font(.footnote)
                    .foregroundStyle(PageColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, PanelMetrics.cardPadding)
                    .accessibilityHidden(true)
            }
        }
    }

    private var empty: some View {
        VStack(alignment: .leading, spacing: Space.m) {
            Text("还没有服务器。支持 CUVEN1 二维码和 hysteria2:// 链接，也可以从照片或截图识别。在服务器上运行一键部署脚本后，终端会显示二维码。部署时默认使用你自己的域名（--domain，自动申请受信任的证书）；只有 IP 地址时可加 --no-domain，但服务器更容易被识别。")
                .font(.subheadline)
                .foregroundStyle(PageColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                router.scan(.primary)
            } label: {
                PanelPillLabel("扫描二维码", systemImage: "qrcode.viewfinder")
            }
            .buttonStyle(PagePillStyle(kind: .primary))
            .disabled(!vpn.canEdit)
        }
        .pageCard()
    }

    // MARK: Danger

    /// Deleting is irreversible, so it lives in its own last card, away from every other control
    /// (GUIDELINES-UI §6.2), and is confirmed from the button itself.
    private var dangerCard: some View {
        VStack(alignment: .leading, spacing: Space.m) {
            VStack(alignment: .leading, spacing: Space.xxs) {
                Text("删除配置和密钥")
                    .font(.body)
                    .foregroundStyle(PageColor.text)
                Text("从 iOS 移除 Cuven Solomon 的 VPN 配置，并删除钥匙串中两种协议的凭据和密钥。")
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
                .confirmationDialog("删除配置和密钥？", isPresented: $confirmsDeletion, titleVisibility: .visible) {
                    Button("删除", role: .destructive) {
                        Task {
                            await vpn.deleteConfiguration()
                            if !vpn.hasSavedConfiguration { dismiss() }
                        }
                    }
                    Button("取消", role: .cancel) {}
                } message: {
                    Text("将移除系统 VPN 配置，并删除本应用保存的 HY2 凭据、WireGuard 私钥、预共享密钥和封装密钥；另一份改过标识符的 Cuven Solomon 保存的凭据会保留。此操作无法撤销。多设备二维码为本机生成的设备密钥也会删除；之后再扫描同一个二维码，会占用一个新的设备名额。")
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

/// One server: a 64 pt row (tile, name, 「主服务器 · 协议」, a tag, a ✓ on the one in use) that
/// expands in place to the details and 重新扫描. Nothing shown is a secret: the endpoint, the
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
            .contextMenu {
                Button {
                    router.scan(role)
                } label: {
                    Label("重新扫描", systemImage: "arrow.clockwise")
                }
                .disabled(!rescanEnabled)
            }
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
                Text((role == .primary ? "主服务器 · " : "备用服务器 · ") + server.protocolTitle)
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
            if vpn.alternateServer != nil {
                fallbackRow
            }
            rescan
                .padding(.top, Space.xs)
        }
        .padding(.leading, PageMetrics.cardPadding + PageMetrics.letterTile + Space.s)
        .padding(.trailing, PageMetrics.cardPadding)
        .padding(.bottom, PageMetrics.cardPadding)
    }

    /// 自动切换 is a property of the pair, chosen in 设置 › 协议.
    private var fallbackRow: some View {
        let on = vpn.automaticFallback && vpn.hasAlternateTransport
        return VStack(alignment: .leading, spacing: 0) {
            PageValueRow("自动切换", value: on ? "已开启" : "未开启")
            Button {
                router.showsServers = false
                router.show(.protocolPicker)
            } label: {
                Text("在“协议”中更改")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PageColor.accentText)
                    .frame(minHeight: Layout.minTapTarget, alignment: .leading)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }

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
                PanelPillLabel("重新扫描", systemImage: "arrow.clockwise")
            }
            .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
            .disabled(!rescanEnabled)
            .accessibilityHint(rescanReason ?? (role == .primary
                ? "扫描新的二维码替换主服务器"
                : "扫描新的二维码替换备用服务器"))
            if let reason = rescanReason {
                Text(reason)
                    .font(.footnote)
                    .foregroundStyle(PageColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityHidden(true)
            }
        }
    }
}
