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
