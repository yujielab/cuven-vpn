import SwiftUI
import UIKit

/// The privacy cover (DESIGN13 H2): one window per scene, above alert level, shown from the moment
/// the scene stops being active until it is active again (`PrivacyCoverPhase`). The app switcher's
/// snapshot and anything seen over Control Center or Notification Center show only the cover, so
/// alerts (one names a captured domain), confirmation dialogs, menus, popovers and sheets are
/// hidden with the rest. It replaces the per-view cover the root and four sheets carried.
///
/// - The window is made when its scene first becomes active and kept hidden, so covering only
///   unhides a laid-out window, synchronously inside `willDeactivate`. It never becomes the key
///   window, so focus and the keyboard stay where they were.
/// - Nothing is animated: a half-faded cover could end up in the snapshot.
/// - It covers whatever made the scene inactive, a system alert included (iOS asking for the
///   camera): the cover stands behind that alert, as the former cover did.
/// - iOS has no public way to keep a still screenshot of the active app; recording and mirroring
///   are `Redaction`'s.
@MainActor
final class PrivacyCoverWindows {
    static let shared = PrivacyCoverWindows()

    private var windows: [ObjectIdentifier: UIWindow] = [:]
    private var phases: [ObjectIdentifier: PrivacyCoverPhase] = [:]
    private var observers: [NSObjectProtocol] = []

    private init() {}

    /// Starts following every scene of the app. Called once, at launch.
    func install() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        let events: [(Notification.Name, PrivacyCoverPhase.Event)] = [
            (UIScene.didActivateNotification, .didActivate),
            (UIScene.willDeactivateNotification, .willDeactivate),
            (UIScene.didEnterBackgroundNotification, .didEnterBackground),
            (UIScene.willEnterForegroundNotification, .willEnterForeground),
        ]
        for (name, event) in events {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] note in
                let scene = note.object as? UIWindowScene
                MainActor.assumeIsolated { self?.handle(event, scene: scene) }
            })
        }
        observers.append(center.addObserver(forName: UIScene.didDisconnectNotification, object: nil,
                                            queue: .main) { [weak self] note in
            let scene = note.object as? UIScene
            MainActor.assumeIsolated { self?.forget(scene) }
        })
        // Scenes that were active before the observers existed get their windows now.
        for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
            _ = window(for: scene)
        }
    }

    private func handle(_ event: PrivacyCoverPhase.Event, scene: UIWindowScene?) {
        guard let scene else { return }
        let id = ObjectIdentifier(scene)
        let phase = (phases[id] ?? .uncovered).next(event)
        phases[id] = phase
        let window = window(for: scene)
        if phase == .covered {
            window.overrideUserInterfaceStyle = Self.interfaceStyle()
        }
        window.isHidden = phase == .uncovered
    }

    private func window(for scene: UIWindowScene) -> UIWindow {
        let id = ObjectIdentifier(scene)
        if let window = windows[id] { return window }
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        let host = UIHostingController(rootView: PrivacyCoverView())
        host.view.accessibilityElementsHidden = true
        window.rootViewController = host
        window.overrideUserInterfaceStyle = Self.interfaceStyle()
        window.isHidden = true
        windows[id] = window
        return window
    }

    private func forget(_ scene: UIScene?) {
        guard let scene else { return }
        let id = ObjectIdentifier(scene)
        windows[id]?.isHidden = true
        windows[id] = nil
        phases[id] = nil
    }

    /// The 外观 setting, as the rest of the app applies it (`cuvenAppearance`).
    private static func interfaceStyle() -> UIUserInterfaceStyle {
        let stored = UserDefaults.standard.string(forKey: AppAppearance.storageKey)
        switch stored.flatMap(AppAppearance.init(rawValue:)) ?? .system {
        case .system: return .unspecified
        case .light: return .light
        case .dark: return .dark
        }
    }
}

/// The cover: the canvas and the Solomon logo, edge to edge on either display of a foldable
/// iPhone. Hidden from VoiceOver.
struct PrivacyCoverView: View {
    var body: some View {
        ZStack {
            CuvenColor.canvas
            Image("SolomonLogo")
                .resizable()
                .interpolation(.high)
                .scaledToFit()
                .frame(width: 120, height: 120)
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
    }
}
