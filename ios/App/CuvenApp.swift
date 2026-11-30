import SwiftUI

@main
struct CuvenApp: App {
    @UIApplicationDelegateAdaptor(ShellAppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup {
            RootView()
        }
    }
}

extension View {
    /// Covers the whole scene while it is inactive or in the background, so the app switcher
    /// snapshot and screen captures taken then show no settings. The cover ignores the safe
    /// area and is applied at the root of each window and sheet, so it fills either display of
    /// a foldable iPhone. It is never animated: a half-faded cover could end up in the snapshot.
    func cuvenPrivacyCover() -> some View {
        modifier(PrivacyCover())
    }
}

private struct PrivacyCover: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        content.overlay {
            ZStack {
                if scenePhase != .active {
                    cover
                        .transition(.identity)
                }
            }
            .transaction { $0.animation = nil }
        }
    }

    private var cover: some View {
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
