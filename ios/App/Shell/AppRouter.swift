import Observation
import SwiftUI

extension Destination {
    /// ⌘1–⌘3 on the floating rail and, with the tab bar, from the hardware keyboard.
    var keyEquivalent: KeyEquivalent { KeyEquivalent(shortcutDigit) }
}

/// Pushes inside 设置. SettingsView registers `.navigationDestination(for: SettingsRoute.self)`.
enum SettingsRoute: Hashable {
    case protocolPicker
    case autoConnect
    case dns
    case obfuscation
    /// 设置 › 传输方式.
    case transportPreference
    case exemptions
    case exemptionRules
    case appearance
    case privacy
    case licenses
    case license(String)
    /// 诊断 moved to 诊断与安全 (SPEC11 §1). The case stays so pushes from older call sites keep
    /// compiling; `AppRouter.show` and `open` send it to 诊断与安全 › 诊断 instead.
    case diagnostics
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
    var securityPath = NavigationPath()
    var settingsPath = NavigationPath()

    /// A section of 诊断与安全 to show, set by a link from elsewhere (for example 「查看诊断」 on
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

    /// Selects 诊断与安全 on one of its sections.
    func showSecurity(_ section: SecuritySection) {
        requestedSecuritySection = section
        securityPath = NavigationPath()
        selection = .security
    }

    /// Selects 设置 and shows one of its pages. 诊断 opens in 诊断与安全.
    func show(_ route: SettingsRoute) {
        if route == .diagnostics {
            showSecurity(.diagnostics)
            return
        }
        selection = .settings
        var path = NavigationPath()
        path.append(route)
        settingsPath = path
    }

    /// Pushes a 设置 page on top of the current one while 设置 is selected, so back returns there;
    /// from another destination it is `show`.
    func open(_ route: SettingsRoute) {
        guard selection == .settings, route != .diagnostics else {
            show(route)
            return
        }
        settingsPath.append(route)
    }

    func popToRoot(_ destination: Destination) {
        switch destination {
        case .home: homePath = NavigationPath()
        case .security: securityPath = NavigationPath()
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
