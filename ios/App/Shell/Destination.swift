import Foundation

// The app's two pages (APP.md) and the three sections of 设置 › 诊断. Foundation only, so the
// navigation rules run in the Linux XCTests; the SwiftUI pieces (key equivalents, stacks) live in
// AppRouter.swift and RootView.swift.

/// The two top-level destinations, in tab bar and rail order. 诊断 lives in 设置; 监控 is pushed
/// from 主屏幕's status line.
enum Destination: String, CaseIterable, Identifiable, Hashable, Sendable {
    /// 主屏幕: connect, the current server and a one-line status. Selected at launch.
    case home
    /// 设置, with 高级 folded and 诊断 under 关于.
    case settings

    var id: Self { self }

    var title: String {
        switch self {
        case .home: "主屏幕"
        case .settings: "设置"
        }
    }

    var systemImage: String {
        switch self {
        case .home: "house"
        case .settings: "gearshape"
        }
    }

    /// ⌘1–⌘2.
    var shortcutDigit: Character {
        switch self {
        case .home: "1"
        case .settings: "2"
        }
    }

    /// The page the app opens on.
    static let launch: Destination = .home
}

/// The sections of 设置 › 诊断, in the order of its segmented control. 监控 left it for 主屏幕.
enum SecuritySection: String, CaseIterable, Identifiable, Hashable, Sendable {
    /// The signature and message checks.
    case diagnostics
    /// The security components and which mode enforces them.
    case components
    /// Neural networks and module updates.
    case models

    var id: Self { self }

    var title: String {
        switch self {
        case .diagnostics: "诊断"
        case .components: "安全组件"
        case .models: "模型"
        }
    }

    /// The section shown before the user picked one.
    static let initial: SecuritySection = .diagnostics

    /// The section a stored raw value names, or the initial one (an unknown value from a later
    /// version included, and 「monitor」 from before 监控 moved to 主屏幕).
    static func restored(_ raw: String) -> SecuritySection {
        SecuritySection(rawValue: raw) ?? initial
    }
}
