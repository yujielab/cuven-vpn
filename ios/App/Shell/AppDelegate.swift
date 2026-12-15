import SwiftUI
import UIKit
import UserNotifications

/// Wires the status notifications (posted by the tunnel extension) into the app. It never asks
/// for permission; the 通知 setting does that when the user turns it on.
final class ShellAppDelegate: NSObject, UIApplicationDelegate {
    private let notifications = ShellNotificationDelegate()

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // 诊断 measures the process's age from here.
        _ = AppProcess.launchUptime
        // What earlier versions stored for 实验性功能 and 对比测试 goes (StorageManifest.Retired).
        LegacyCleanup.run()
        // One cover window per scene while it is not active (DESIGN13 H2).
        PrivacyCoverWindows.shared.install()
        let center = UNUserNotificationCenter.current()
        center.delegate = notifications
        // Only the app registers categories: the call replaces the whole set, and the extension's
        // notices use the app's categories. Categories persist, and the app has run before any
        // notice can be allowed.
        center.setNotificationCategories([Self.statusCategory])
        return true
    }

    /// Third-party keyboards are refused (DESIGN13 H5): the rule editor, the app's only text field,
    /// takes domains, and a keyboard extension with full access could send what is typed off the
    /// device. The system keyboard is used instead.
    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        extensionPointIdentifier != .keyboard
    }

    /// The status notice's category, whose hidden-preview text says only 「状态有更新」.
    private static var statusCategory: UNNotificationCategory {
        UNNotificationCategory(
            identifier: StatusNotificationIDs.category, actions: [], intentIdentifiers: [],
            hiddenPreviewsBodyPlaceholder: StatusNoticeCopy.hiddenPreviewsPlaceholder, options: []
        )
    }
}

/// While Cuven Solomon is in front its own screens show the state, so a status notice only goes
/// to Notification Center (no banner, no sound). Opening a notice shows 主屏幕, where the
/// connection card and its callouts explain the state (始终开启已暂停 offers 恢复 there). iOS's
/// 「Cuven Solomon 通知设置」 link opens 设置 › 通知.
final class ShellNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.list])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        if response.actionIdentifier == UNNotificationDefaultActionIdentifier {
            Task { @MainActor in
                AppRouter.shared.popToRoot(.home)
                AppRouter.shared.select(.home)
            }
        }
        completionHandler()
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, openSettingsFor notification: UNNotification?) {
        Task { @MainActor in
            let router = AppRouter.shared
            var path = NavigationPath()
            path.append(NotificationSettingsRoute.notifications)
            router.settingsPath = path
            router.select(.settings)
        }
    }
}
