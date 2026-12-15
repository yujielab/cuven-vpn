import NetworkExtension
import SwiftUI

/// The app's root. It owns the navigation chrome, keeps the controller in step with iOS (the
/// lifecycle the former single-screen app had), and hosts what every destination shares: the
/// scanner sheet, 主屏幕's server sheet and the 外观 setting (the privacy cover is a window of its
/// own, `PrivacyCoverWindows`). Two pages
/// (APP.md): 主屏幕 and 设置; the app opens on 主屏幕. The always-on disconnect confirmation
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
            // One accent on every page (VISUAL11 C6).
            .tint(PageColor.accent)
            .environmentObject(vpn)
            .environmentObject(router)
            .environment(router)
            // Pages pick their title style from it (`cuvenPageTitle`).
            .environment(\.cuvenSystemBarPlacement, barPlacement)
    }

    /// The scanner role for the root's presenter.
    private var rootScanRole: Binding<ScanRole?> {
        Binding(get: { router.scanRole }, set: { router.scanRole = $0 })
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

    /// The one screen (APP.md): one NavigationStack, no tab bar. 「其它」's pages push onto it.
    private var shell: some View {
        NavigationStack(path: $router.homePath) {
            HomeView()
        }
        .modifier(SaveBarHost())
        .modifier(CaptureBarHost())
    }
}
