import Observation
import SwiftUI

extension Destination {
    /// ⌘1–⌘2 on the floating rail and, with the tab bar, from the hardware keyboard.
    var keyEquivalent: KeyEquivalent { KeyEquivalent(shortcutDigit) }
}

/// Pushes inside 主屏幕. HomeView registers `.navigationDestination(for: HomeRoute.self)`.
enum HomeRoute: Hashable {
    /// 监控, from the status line.
    case monitor
}

/// Pushes inside 设置. SettingsView registers `.navigationDestination(for: SettingsRoute.self)`.
/// DNS, 混淆强度, 传输方式 and 外观 are edited in place on 设置.
enum SettingsRoute: Hashable {
    /// 关于 › 诊断: 诊断, 安全组件 and 模型 (`AppRouter.showSecurity`).
    case diagnostics
    case protocolPicker
    /// 设置 › Cuven Solomon and Cuven Rome: each protocol's own page.
    case solomon
    case rome
    case exemptions
    case exemptionRules
    case privacy
    case licenses
    case license(String)
}

/// Navigation state shared by both shells (tab bar and floating rail), so folding, unfolding,
/// rotating or resizing keeps the selected destination and every destination's pushes. It also
/// owns the presentations that every screen shares: the QR scanner sheet, the server sheet of
/// 主屏幕 and the always-on disconnect confirmation, all hosted by RootView.
///
/// Screens can read it either way: `@EnvironmentObject var router: AppRouter` or
/// `@Environment(AppRouter.self) var router`. RootView injects both. Views track only the
/// properties they read (Observation); the ObservableObject conformance is for the
/// `@EnvironmentObject` spelling and never publishes by itself.
@MainActor
@Observable
final class AppRouter: ObservableObject {
    /// The one router of the app. The notification delegate routes through it as well.
    static let shared = AppRouter()

    var selection: Destination = .launch

    // Each destination's NavigationStack path. RootView owns the stacks.
    var homePath = NavigationPath()
    var settingsPath = NavigationPath()

    /// A section of 设置 › 诊断 to show, set by a link from elsewhere (for example 「查看诊断」 on
    /// 监控's stale callout). The page takes it into its own stored selection and clears it.
    var requestedSecuritySection: SecuritySection?

    /// Presents 主屏幕's server sheet while true.
    var showsServers = false
    /// Presents the scanner sheet while non-nil.
    var scanRole: ScanRole?
    /// Presents 「断开并关闭始终开启？」.
    var confirmsDisconnect = false

    init() {}

    func select(_ destination: Destination) {
        selection = destination
    }

    /// Shows 设置 › 诊断 on one of its sections.
    func showSecurity(_ section: SecuritySection) {
        requestedSecuritySection = section
        open(.diagnostics)
    }

    /// Pushes a page of the 诊断 page (a component, the details of a check) on 设置's stack.
    func pushSecurity(_ route: SecurityRoute) {
        settingsPath.append(route)
    }

    /// Pushes 监控 on 主屏幕.
    func showMonitor() {
        selection = .home
        var path = NavigationPath()
        path.append(HomeRoute.monitor)
        homePath = path
    }

    /// Selects 设置 and shows one of its pages.
    func show(_ route: SettingsRoute) {
        selection = .settings
        var path = NavigationPath()
        path.append(route)
        settingsPath = path
    }

    /// Pushes a 设置 page on top of the current one while 设置 is selected, so back returns there;
    /// from another destination it is `show`.
    func open(_ route: SettingsRoute) {
        guard selection == .settings else {
            show(route)
            return
        }
        settingsPath.append(route)
    }

    func popToRoot(_ destination: Destination) {
        switch destination {
        case .home: homePath = NavigationPath()
        case .settings: settingsPath = NavigationPath()
        }
    }

    /// Opens 主屏幕's server sheet (the current-server card).
    func showServerList() {
        selection = .home
        showsServers = true
    }

    /// Opens the scanner for a primary or an alternate code. The controller re-checks
    /// `canEdit` when the code is imported. RootView presents it over the server sheet while that
    /// is open, so the two never compete for one presenter.
    func scan(_ role: ScanRole) {
        guard scanRole == nil else { return }
        scanRole = role
    }

    /// Disconnecting turns 始终开启 off, which exposes the real IP, so with always-on saved it is
    /// confirmed first. Every disconnect control in the app goes through here.
    func requestDisconnect() {
        let vpn = VPNController.shared
        guard vpn.canStop else { return }
        if vpn.savedAlwaysOn {
            confirmsDisconnect = true
        } else {
            Task { await vpn.disconnect() }
        }
    }
}
