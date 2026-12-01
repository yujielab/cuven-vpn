import NetworkExtension
import SwiftUI

// 服务器 (DESIGN-UI §2.3, amended by SPEC-UI §8.9): the primary and alternate server cards, the
// slot for adding an alternate, and the separate danger card. Server data only ever comes from QR
// codes, so the only actions are scanning again and deleting everything. Cards sit in two equal
// columns when the measured width holds them (GUIDELINES-UI §1.5); the switch is an AnyLayout,
// so an expanded 详细信息 strip stays expanded across folding and rotation.

struct ServersView: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @ScaledMetric(relativeTo: .body) private var columnMin: CGFloat = Layout.columnMinWidth
    @State private var contentWidth: CGFloat = 0
    @State private var confirmsDeletion = false

    private var twoColumns: Bool {
        CuvenColumns.isTwoColumn(width: contentWidth, columnMin: columnMin, dynamicTypeSize: dynamicTypeSize)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Layout.sectionGap(horizontalSizeClass)) {
                header
                servers
                if vpn.hasSavedConfiguration {
                    dangerCard
                }
            }
            .padding(.top, Layout.pageTop)
            .padding(.bottom, Layout.pageBottom)
            .frame(maxWidth: Layout.dashboardWidth, alignment: .leading)
            .cuvenReadWidth($contentWidth)
            .frame(maxWidth: .infinity)
        }
        .cuvenScreenMargins()
        .background(CuvenColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        .navigationTitle("服务器")
        .navigationBarTitleDisplayMode(.large)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    router.scan(.primary)
                } label: {
                    Label("扫描二维码", systemImage: "qrcode.viewfinder")
                }
                .disabled(!vpn.canEdit)
                .accessibilityHint(vpn.editBlockReason ?? "")
            }
        }
    }

    // MARK: Header

    private var header: some View {
        let banner = ServersBanner(loading: !vpn.loaded ? vpn.editBlockReason : nil, error: vpn.error)
        return VStack(alignment: .leading, spacing: Space.m) {
            Text("服务器信息只来自二维码。更换服务器或更新密钥时，重新扫描即可。")
                .cuvenFont(.rowDetail)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: Layout.readableWidth, alignment: .leading)
            if let loading = banner.loading {
                Callout(loading, tone: .neutral)
                    .transition(Motion.insert(reduceMotion))
            }
            if let error = banner.error {
                Callout(error, tone: .critical)
                    .accessibilityAddTraits(.updatesFrequently)
                    .transition(Motion.insert(reduceMotion))
            }
        }
        .animation(reduceMotion ? Motion.reduced : Motion.reveal, value: banner)
    }

    // MARK: Servers

    @ViewBuilder
    private var servers: some View {
        if let server = vpn.server {
            let layout = twoColumns
                ? AnyLayout(HStackLayout(alignment: .top, spacing: Layout.columnGap))
                : AnyLayout(VStackLayout(alignment: .leading, spacing: Layout.cardGap))
            layout {
                ServerCard(server: server, role: .primary)
                    .frame(maxWidth: .infinity, alignment: .top)
                if let alternate = vpn.alternateServer {
                    ServerCard(server: alternate, role: .alternate)
                        .frame(maxWidth: .infinity, alignment: .top)
                } else if vpn.hasSavedConfiguration {
                    AddAlternateCard()
                        .frame(maxWidth: .infinity, alignment: .top)
                }
            }
        } else if vpn.loaded {
            ScanEmptyCard(action: { router.scan(.primary) })
                .disabled(!vpn.canEdit)
                .frame(maxWidth: twoColumns ? columnWidth : .infinity, alignment: .leading)
        }
    }

    /// The width of one card column in the two-column layout.
    private var columnWidth: CGFloat {
        CuvenColumns.columnWidth(width: contentWidth, twoColumns: true)
    }

    // MARK: Danger card

    /// Deleting is irreversible, so it lives in its own last card, outline-critical, away from
    /// every other control (GUIDELINES-UI §6.2), and is confirmed from the button itself.
    private var dangerCard: some View {
        CuvenCard {
            VStack(alignment: .leading, spacing: Layout.controlGap) {
                VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                    Text("删除配置和密钥")
                        .cuvenFont(.rowTitle)
                        .foregroundStyle(CuvenColor.textPrimary)
                    Text("从 iOS 移除 Cuven Solomon 的 VPN 配置，并删除钥匙串中两种协议的凭据和密钥。")
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                VStack(alignment: .leading, spacing: Space.xs) {
                    Button(role: .destructive) {
                        confirmsDeletion = true
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                    .buttonStyle(CuvenOutlineButtonStyle(iconLeading: true))
                    .disabled(!vpn.canDelete)
                    .accessibilityHint(vpn.deleteBlockReason ?? "")
                    .confirmationDialog("删除配置和密钥？", isPresented: $confirmsDeletion, titleVisibility: .visible) {
                        Button("删除", role: .destructive) {
                            Task { await vpn.deleteConfiguration() }
                        }
                        Button("取消", role: .cancel) {}
                    } message: {
                        Text("将移除系统 VPN 配置，并删除已保存的 HY2 凭据、WireGuard 私钥、预共享密钥和封装密钥。此操作无法撤销。多设备二维码为本机生成的设备密钥也会删除；之后再扫描同一个二维码，会占用一个新的设备名额。")
                    }
                    if !vpn.canDelete, let reason = vpn.deleteBlockReason {
                        Text(reason)
                            .cuvenFont(.reason)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityHidden(true)
                    }
                }
            }
        }
        .frame(maxWidth: twoColumns ? columnWidth : .infinity, alignment: .leading)
    }
}

/// What the header shows above the cards.
private struct ServersBanner: Equatable {
    /// Why nothing can change while the configuration is being read or could not be read.
    let loading: String?
    let error: String?
}

/// The slot for an alternate server (DESIGN-UI §2.3 "Add alternate"): the whole dashed card is
/// the button. A disabled slot dims and says why under it.
private struct AddAlternateCard: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 36

    var body: some View {
        let reason = vpn.canScanAlternate ? nil : vpn.alternateScanBlockReason
        VStack(alignment: .leading, spacing: Space.xs) {
            Button {
                router.scan(.alternate)
            } label: {
                DashedCard {
                    Image(systemName: "plus.circle")
                        .font(.system(size: iconSize, weight: .regular))
                        .foregroundStyle(CuvenColor.textSecondary)
                        .accessibilityHidden(true)
                    VStack(spacing: Layout.rowTextSpacing) {
                        Text("添加备用服务器")
                            .cuvenFont(.cardTitle)
                            .foregroundStyle(CuvenColor.textPrimary)
                        Text("扫描另一种协议的二维码。所在网络阻断当前协议时，Cuven Solomon 可以自动切换。")
                            .cuvenFont(.rowDetail)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .buttonStyle(DashedCardButtonStyle())
            .disabled(!vpn.canScanAlternate)
            .accessibilityHint(reason ?? "")
            if let reason {
                Text(reason)
                    .cuvenFont(.reason)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, Keyline.content)
                    .accessibilityHidden(true)
            }
        }
    }
}

/// An immediate, subtle press tint inside the dashed outline (color never animates on press).
private struct DashedCardButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background {
                Radius.cardShape
                    .fill(CuvenColor.sunken.opacity(configuration.isPressed ? 1 : 0))
                    .transaction { $0.animation = nil }
            }
            .contentShape(Radius.cardShape)
    }
}
