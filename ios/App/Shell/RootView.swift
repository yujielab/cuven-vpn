import NetworkExtension
import SwiftUI

/// The app's root. It picks the navigation chrome, keeps the controller in step with iOS (the
/// lifecycle that ConnectionView had), and hosts what every destination shares: the scanner
/// sheet, the always-on disconnect confirmation, the 外观 setting and the privacy cover.
///
/// Chrome:
/// - The system TabView wherever the system owns the bars: compact width, and on iOS 27.1+ every
///   context where the system places a vertical bar (iPhone Duo). There the system draws its
///   own Liquid Glass bar, horizontal or vertical, and minimizes it on scroll.
/// - The floating glass rail on regular width where the system places no vertical bar (iPad,
///   large phones in landscape, the unfolded display in portrait), hosted as a safe-area bar so
///   content and scroll edge effects make room for it.
///
/// Each destination's NavigationStack lives here, bound to the router's paths. Screens set their
/// titles and toolbars and register their own `navigationDestination`s; they never create a
/// NavigationStack themselves.
struct RootView: View {
    var body: some View {
        if #available(iOS 27.1, *) {
            VerticalBarAwareRoot()
        } else {
            ShellRoot(systemPlacesVerticalBar: false)
        }
    }
}

@available(iOS 27.1, *)
private struct VerticalBarAwareRoot: View {
    /// nil where the system never places a vertical bar.
    @Environment(\.toolbarVerticalEdge) private var toolbarVerticalEdge

    var body: some View {
        ShellRoot(systemPlacesVerticalBar: toolbarVerticalEdge != nil)
    }
}

private struct ShellRoot: View {
    let systemPlacesVerticalBar: Bool

    @ObservedObject private var vpn = VPNController.shared
    @ObservedObject private var router = AppRouter.shared
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var usesRail: Bool {
        horizontalSizeClass == .regular && !systemPlacesVerticalBar
    }

    var body: some View {
        shell
            .background(CuvenColor.canvas.ignoresSafeArea())
            .sheet(item: $router.scanRole) { role in
                QRScannerView(role: role) { code in
                    await vpn.importCode(code, role: role)
                }
                .environmentObject(vpn)
                .environmentObject(router)
                .environment(router)
                .tint(CuvenColor.accent)
                .cuvenAppearance()
            }
            .alert("断开并关闭始终开启？", isPresented: $router.confirmsDisconnect) {
                Button("断开", role: .destructive) {
                    Task { await vpn.disconnect() }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("断开连接会关闭「始终开启」。之后流量不经 VPN 直接发出，网站和所在网络会看到你的真实 IP 地址。需要时可重新开启。")
            }
            .task { await vpn.load() }
            .onChange(of: scenePhase) { _, phase in
                guard phase == .active else { return }
                vpn.refreshStatus()
                // iOS may have turned on-demand off meanwhile, for example from Settings.
                Task { await vpn.reloadConfiguration() }
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
                vpn.refreshStatus()
                if vpn.status == .disconnected {
                    Task { await vpn.reloadConfiguration() }
                }
            }
            .cuvenAppearance()
            // Outermost, after every animation, so the app switcher never sees a half-faded cover.
            .cuvenPrivacyCover()
            .tint(CuvenColor.accent)
            .environmentObject(vpn)
            .environmentObject(router)
            .environment(router)
    }

    // MARK: Shells

    @ViewBuilder
    private var shell: some View {
        if usesRail {
            railShell
        } else {
            tabShell
        }
    }

    private var tabShell: some View {
        TabView(selection: $router.selection) {
            ForEach(Destination.allCases) { destination in
                stack(for: destination)
                    .tabItem {
                        Label(destination.title, systemImage: destination.systemImage)
                    }
                    .tag(destination)
            }
        }
        .cuvenTabBarMinimize()
    }

    /// Only the selected destination is on screen, so screens that poll while visible (监控)
    /// stop when another one is chosen. The swap is a short crossfade: no full-screen blur.
    private var railShell: some View {
        hostingRail(
            ZStack {
                stack(for: router.selection)
                    .id(router.selection)
                    .transition(.opacity)
            }
            .animation(reduceMotion ? Motion.reduced : Motion.fade, value: router.selection)
        )
    }

    @ViewBuilder
    private func hostingRail<Content: View>(_ content: Content) -> some View {
        let status = railStatus
        let rail = FloatingRail(selection: $router.selection, status: status.glyph, statusLabel: status.label)
            // Margin to the safe-area edge and to the content: Layout.railReserve in all.
            .padding(.horizontal, Layout.railMargin)
        if #available(iOS 26, *) {
            content.safeAreaBar(edge: .trailing, spacing: 0) { rail }
        } else {
            content.safeAreaInset(edge: .trailing, spacing: 0) { rail }
        }
    }

    @ViewBuilder
    private func stack(for destination: Destination) -> some View {
        switch destination {
        case .connection:
            NavigationStack(path: $router.connectionPath) {
                HomeView()
            }
        case .monitor:
            NavigationStack(path: $router.monitorPath) {
                MonitorView()
            }
        case .servers:
            NavigationStack(path: $router.serversPath) {
                ServersView()
            }
            .modifier(SaveBarHost())
        case .settings:
            NavigationStack(path: $router.settingsPath) {
                SettingsView()
            }
            .modifier(SaveBarHost())
        }
    }

    // MARK: Rail status

    private struct RailStatus {
        let glyph: GlyphState
        let label: String
    }

    /// The rail's status glyph and its spoken text. It follows the hero's state table in short
    /// form; the glyph is not a control.
    private var railStatus: RailStatus {
        if !vpn.loaded {
            if vpn.busy { return RailStatus(glyph: .progress(nil), label: "读取 VPN 配置") }
            return RailStatus(glyph: .failed, label: "无法读取配置")
        }
        if vpn.applyingSettings { return RailStatus(glyph: .progress(nil), label: "正在应用设置") }
        if vpn.server == nil { return RailStatus(glyph: .idle, label: "未配置") }
        switch vpn.status {
        case .connected:
            return RailStatus(glyph: .done, label: "已连接")
        case .connecting:
            return RailStatus(glyph: .connecting, label: "正在连接")
        case .reasserting:
            return RailStatus(glyph: .progress(nil), label: "正在重新连接，流量已阻断")
        case .disconnecting:
            return RailStatus(glyph: .progress(nil), label: "正在断开")
        default:
            break
        }
        if vpn.alwaysOnPaused { return RailStatus(glyph: .paused, label: "始终开启已暂停") }
        if vpn.error != nil { return RailStatus(glyph: .failed, label: "连接失败") }
        if vpn.savedAlwaysOn { return RailStatus(glyph: .idle, label: "等待自动连接") }
        return RailStatus(glyph: .idle, label: "未连接")
    }
}
