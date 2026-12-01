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
        UNUserNotificationCenter.current().delegate = notifications
        return true
    }
}

/// While Cuven Solomon is in front its own screens show the state, so a status notice only goes
/// to Notification Center (no banner, no sound). Opening a notice shows 连接, where the hero and
/// its callouts explain the state (始终开启已暂停 offers 恢复 there). iOS's 「Cuven Solomon 通知
/// 设置」 link opens 设置 › 通用 › 通知.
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
                AppRouter.shared.popToRoot(.connection)
                AppRouter.shared.select(.connection)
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
