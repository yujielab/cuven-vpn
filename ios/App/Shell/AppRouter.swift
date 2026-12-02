import Observation
import SwiftUI

/// The four top-level destinations, in tab bar and rail order.
enum Destination: String, CaseIterable, Identifiable, Hashable {
    case connection
    case monitor
    case servers
    case settings

    var id: Self { self }

    var title: String {
        switch self {
        case .connection: "连接"
        case .monitor: "监控"
        case .servers: "服务器"
        case .settings: "设置"
        }
    }

    var systemImage: String {
        switch self {
        case .connection: "shield.lefthalf.filled"
        case .monitor: "waveform.path.ecg"
        case .servers: "server.rack"
        case .settings: "gearshape"
        }
    }

    /// ⌘1–⌘4 on the floating rail.
    var keyEquivalent: KeyEquivalent {
        switch self {
        case .connection: "1"
        case .monitor: "2"
        case .servers: "3"
        case .settings: "4"
        }
    }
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
    /// 设置 › 关于 › 诊断.
    case diagnostics
}

/// Navigation state shared by both shells (tab bar and floating rail), so folding, unfolding,
/// rotating or resizing keeps the selected destination and every destination's pushes. It also
/// owns the presentations that every screen shares: the QR scanner sheet and the always-on
/// disconnect confirmation, both hosted by RootView.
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

    var selection: Destination = .connection

    // Each destination's NavigationStack path. RootView owns the stacks.
    var connectionPath = NavigationPath()
    var monitorPath = NavigationPath()
    var serversPath = NavigationPath()
    var settingsPath = NavigationPath()

    /// Presents the scanner sheet while non-nil.
    var scanRole: ScanRole?
    /// Presents 「断开并关闭始终开启？」.
    var confirmsDisconnect = false

    init() {}

    func select(_ destination: Destination) {
        selection = destination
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
        case .connection: connectionPath = NavigationPath()
        case .monitor: monitorPath = NavigationPath()
        case .servers: serversPath = NavigationPath()
        case .settings: settingsPath = NavigationPath()
        }
    }

    /// Opens the scanner for a primary or an alternate code. The controller re-checks
    /// `canEdit` when the code is imported.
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
