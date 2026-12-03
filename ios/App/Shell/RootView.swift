import NetworkExtension
import SwiftUI

/// The app's root. It owns the navigation chrome, keeps the controller in step with iOS (the
/// lifecycle the former single-screen app had), and hosts what every destination shares: the
/// scanner sheet, 主屏幕's server sheet and the 外观 setting (the privacy cover is a window of its
/// own, `PrivacyCoverWindows`). Three pages
/// (SPEC11 §1): 主屏幕, 诊断与安全 and 设置; the app opens on 主屏幕. The always-on disconnect confirmation
/// is anchored to the connect control that asks for it (GUIDELINES-UI §6.3).
///
/// Chrome (iPhone Duo HIG; GUIDELINES-UI §0.1 and §2.3):
/// - One system TabView in every size class. On iPhone it is the bottom Liquid Glass tab bar,
///   minimized on scroll; on iPhone Duo the system turns it into its vertical glass strip by
///   itself; on iPad before iOS 27.1 it is the system's own tab bar.
/// - The custom floating rail stands in for the tab bar only on iOS 27.1+, at regular width,
///   where the system says it places no vertical bar (`toolbarVerticalEdge == nil`). The tab bar
///   is hidden there, so the rail never sits next to a system bar. It is hosted as a trailing
///   safe-area bar, so content and scroll edge effects make room for it.
/// - Switching between the tab bar and the rail never changes view identity: the TabView and
///   every NavigationStack stay, with their paths, scroll positions and glyph states.
///
/// Each destination's NavigationStack lives here, bound to the router's paths. Screens set their
/// titles and toolbars and register their own `navigationDestination`s; they never create a
/// NavigationStack themselves.
struct RootView: View {
    var body: some View {
        // The OS-version branch lives in the design system (Glass.swift), never in screens.
        CuvenSystemBarReader { placement in
            ShellRoot(barPlacement: placement)
        }
    }
}

private struct ShellRoot: View {
    let barPlacement: CuvenSystemBarPlacement

    @ObservedObject private var vpn = VPNController.shared
    @ObservedObject private var router = AppRouter.shared
    @ObservedObject private var capture = ExemptionCapture.shared
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    private var usesRail: Bool {
        barPlacement.allowsFloatingRail(horizontalSizeClass)
    }

    var body: some View {
        shell
            .background(PageColor.canvas.ignoresSafeArea())
            // One presenter for the scanner at a time: the root, or the server sheet while that
            // is open (a sheet cannot be presented from under another one).
            .sheet(item: rootScanRole) { role in
                scanner(role)
            }
            .sheet(isPresented: $router.showsServers) {
                ServerSheet()
                    .environmentObject(vpn)
                    .environmentObject(router)
                    .environment(router)
                    .tint(PageColor.accent)
                    .cuvenAppearance()
                    .sheet(item: $router.scanRole) { role in
                        scanner(role)
                    }
                    .cuvenRedactionScope()
            }
            // The cleaned capture opens over any tab (DESIGN6-capture §11.5).
            .sheet(isPresented: Binding(
                get: { capture.phase == .review && capture.result != nil },
                set: { presented in
                    if !presented, capture.phase == .review {
                        Task { await capture.finishReview(adding: [], vpn: vpn) }
                    }
                }
            )) {
                if let result = capture.result {
                    CaptureReviewSheet(result: result)
                        .environmentObject(vpn)
                        .tint(PageColor.accent)
                        .cuvenAppearance()
                        .cuvenRedactionScope()
                }
            }
            .task {
                await vpn.load()
                await capture.restore(vpn)
                // The registry re-verifies the active modules; the extension's copy follows it.
                await ModuleUpdater.shared.load()
                await ModuleUpdater.shared.syncExtension()
            }
            .onChange(of: vpn.hasSavedConfiguration) { _, saved in
                // A first saved server brings the shared keychain group the extension reads.
                guard saved else { return }
                Task { await ModuleUpdater.shared.syncExtension() }
            }
            .onChange(of: scenePhase) { _, phase in
                guard phase == .active else { return }
                vpn.refreshStatus()
                Task { await capture.restore(vpn) }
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
            // 「仍然显示」 while the screen is recorded or mirrored (DESIGN13 H3); each sheet has its own.
            .cuvenRedactionScope()
            // One accent on all three pages (VISUAL11 C6).
            .tint(PageColor.accent)
            .environmentObject(vpn)
            .environmentObject(router)
            .environment(router)
            // Pages pick their title style from it (`cuvenPageTitle`).
            .environment(\.cuvenSystemBarPlacement, barPlacement)
    }

    /// The scanner role for the root's presenter: nil while the server sheet is up, which then
    /// presents the scanner itself.
    private var rootScanRole: Binding<ScanRole?> {
        Binding(
            get: { router.showsServers ? nil : router.scanRole },
            set: { router.scanRole = $0 }
        )
    }

    private func scanner(_ role: ScanRole) -> some View {
        QRScannerView(role: role) { code in
            await vpn.importCode(code, role: role)
        }
        .environmentObject(vpn)
        .environmentObject(router)
        .environment(router)
        .tint(PageColor.accent)
        .cuvenAppearance()
        .cuvenRedactionScope()
    }

    // MARK: Shell

    /// The one TabView. With the rail, each tab hides the system tab bar and the rail is hosted
    /// on the trailing edge; the tree is the same either way, so nothing resets when a window
    /// is resized, folded or rotated across the boundary.
    private var shell: some View {
        let rail = usesRail
        let status = railStatus
        return TabView(selection: $router.selection) {
            ForEach(Destination.allCases) { destination in
                stack(for: destination)
                    .cuvenSystemTabBarHidden(rail)
                    .tabItem {
                        Label(destination.title, systemImage: destination.systemImage)
                    }
                    .tag(destination)
            }
        }
        .cuvenTabBarMinimize()
        .cuvenTrailingBar(spacing: 0) {
            if rail {
                FloatingRail(selection: $router.selection, status: status.glyph, statusLabel: status.label)
                    // 16 pt from the safe edge; the content keeps its own screen margin.
                    .padding(.trailing, Layout.floatingMargin)
            }
        }
        .background {
            // ⌘1–⌘3 with the tab bar too (the rail's items carry their own).
            if !rail {
                ShellKeyboardShortcuts(selection: $router.selection)
            }
        }
    }

    @ViewBuilder
    private func stack(for destination: Destination) -> some View {
        switch destination {
        case .home:
            NavigationStack(path: $router.homePath) {
                HomeView()
            }
            .modifier(CaptureBarHost())
        case .security:
            NavigationStack(path: $router.securityPath) {
                SecurityView()
            }
            .modifier(CaptureBarHost())
        case .settings:
            NavigationStack(path: $router.settingsPath) {
                SettingsView()
            }
            .modifier(SaveBarHost())
            .modifier(CaptureBarHost())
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

/// Invisible buttons that give the three destinations ⌘1–⌘3 while the system tab bar is shown
/// (the floating rail's items carry the same shortcuts). They take no space and are hidden from
/// VoiceOver; the shortcuts show in the hardware keyboard's ⌘ overlay.
private struct ShellKeyboardShortcuts: View {
    @Binding var selection: Destination

    var body: some View {
        ZStack {
            ForEach(Destination.allCases) { destination in
                Button(destination.title) {
                    selection = destination
                }
                .keyboardShortcut(destination.keyEquivalent, modifiers: .command)
            }
        }
        .frame(width: 0, height: 0)
        .opacity(0)
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }
}
