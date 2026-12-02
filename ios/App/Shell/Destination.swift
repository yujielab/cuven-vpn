import Foundation

// The app's three pages (SPEC11 §1) and the four sections of 诊断与安全. Foundation only, so the
// navigation rules run in the Linux XCTests; the SwiftUI pieces (key equivalents, stacks) live in
// AppRouter.swift and RootView.swift.

/// The three top-level destinations, in tab bar and rail order.
enum Destination: String, CaseIterable, Identifiable, Hashable, Sendable {
    /// 主屏幕: connection, current server and the speed test. Selected at launch.
    case home
    /// 诊断与安全: 监控, 诊断, 安全组件 and 模型.
    case security
    /// 设置.
    case settings

    var id: Self { self }

    var title: String {
        switch self {
        case .home: "主屏幕"
        case .security: "诊断与安全"
        case .settings: "设置"
        }
    }

    var systemImage: String {
        switch self {
        case .home: "house"
        case .security: "checkmark.shield"
        case .settings: "gearshape"
        }
    }

    /// ⌘1–⌘3.
    var shortcutDigit: Character {
        switch self {
        case .home: "1"
        case .security: "2"
        case .settings: "3"
        }
    }

    /// The page the app opens on.
    static let launch: Destination = .home
}

/// The sections of 诊断与安全, in the order of its segmented control.
enum SecuritySection: String, CaseIterable, Identifiable, Hashable, Sendable {
    /// Live statistics, the protection summary and this connection's facts (the old 监控 tab).
    case monitor
    /// The signature and message checks (the old 设置 › 关于 › 诊断).
    case diagnostics
    /// The security components and which mode enforces them.
    case components
    /// Neural networks and module updates.
    case models

    var id: Self { self }

    var title: String {
        switch self {
        case .monitor: "监控"
        case .diagnostics: "诊断"
        case .components: "安全组件"
        case .models: "模型"
        }
    }

    /// The section shown before the user picked one.
    static let initial: SecuritySection = .monitor

    /// The section a stored raw value names, or the initial one (an unknown value from a later
    /// version included).
    static func restored(_ raw: String) -> SecuritySection {
        SecuritySection(rawValue: raw) ?? initial
    }
}
