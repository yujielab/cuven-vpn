import SwiftUI
import UIKit

/// The 外观 setting. Not sensitive, so it lives in UserDefaults like the notice flag.
enum AppAppearance: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    static let storageKey = "cuven.appearance"

    var id: Self { self }

    var title: String {
        switch self {
        case .system: "系统"
        case .light: "浅色"
        case .dark: "深色"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    fileprivate var interfaceStyle: UIUserInterfaceStyle {
        switch self {
        case .system: .unspecified
        case .light: .light
        case .dark: .dark
        }
    }
}

extension View {
    /// Applies the 外观 setting. Used on RootView and on the scanner sheet root.
    func cuvenAppearance() -> some View {
        modifier(AppearanceModifier())
    }
}

private struct AppearanceModifier: ViewModifier {
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system

    func body(content: Content) -> some View {
        content
            .preferredColorScheme(appearance.colorScheme)
            .onAppear { applyToWindows(appearance) }
            .onChange(of: appearance) { _, value in applyToWindows(value) }
    }

    /// `preferredColorScheme(nil)` does not always hand control back to the system after a fixed
    /// scheme was set, so the window override is set as well. Sheets live in the same window.
    private func applyToWindows(_ appearance: AppAppearance) {
        for scene in UIApplication.shared.connectedScenes {
            guard let windowScene = scene as? UIWindowScene else { continue }
            for window in windowScene.windows {
                window.overrideUserInterfaceStyle = appearance.interfaceStyle
            }
        }
    }
}
