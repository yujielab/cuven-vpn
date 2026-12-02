import Foundation
public enum UNAuthorizationStatus: Int, Sendable { case notDetermined, denied, authorized, provisional, ephemeral }
public enum UNNotificationSetting: Int, Sendable { case notSupported, disabled, enabled }
public enum UNShowPreviewsSetting: Int, Sendable { case always, whenAuthenticated, never }
public enum UNNotificationInterruptionLevel: UInt, Sendable { case passive, active, timeSensitive, critical }
public struct UNAuthorizationOptions: OptionSet, Sendable { public let rawValue: UInt; public init(rawValue: UInt) { self.rawValue = rawValue }; public static let badge = UNAuthorizationOptions(rawValue: 1), sound = UNAuthorizationOptions(rawValue: 2), alert = UNAuthorizationOptions(rawValue: 4), providesAppNotificationSettings = UNAuthorizationOptions(rawValue: 32), provisional = UNAuthorizationOptions(rawValue: 64), timeSensitive = UNAuthorizationOptions(rawValue: 256) }
public struct UNNotificationPresentationOptions: OptionSet, Sendable { public let rawValue: UInt; public init(rawValue: UInt) { self.rawValue = rawValue }; public static let badge = UNNotificationPresentationOptions(rawValue: 1), sound = UNNotificationPresentationOptions(rawValue: 2), list = UNNotificationPresentationOptions(rawValue: 8), banner = UNNotificationPresentationOptions(rawValue: 16) }
open class UNNotificationSettings: NSObject, @unchecked Sendable {
    open var authorizationStatus: UNAuthorizationStatus { .notDetermined }
    open var timeSensitiveSetting: UNNotificationSetting { .notSupported }
    open var showPreviewsSetting: UNShowPreviewsSetting { .always }
    open var lockScreenSetting: UNNotificationSetting { .notSupported }
    open var notificationCenterSetting: UNNotificationSetting { .notSupported }
    open var alertSetting: UNNotificationSetting { .notSupported }
    open var soundSetting: UNNotificationSetting { .notSupported }
}
open class UNNotificationSound: NSObject, @unchecked Sendable { open class var `default`: UNNotificationSound { UNNotificationSound() } }
open class UNNotificationContent: NSObject, @unchecked Sendable {
    open var title: String { "" }
    open var body: String { "" }
    open var userInfo: [AnyHashable: Any] { [:] }
    open var threadIdentifier: String { "" }
}
open class UNMutableNotificationContent: UNNotificationContent {
    open override var title: String { get { "" } set {} }
    open override var body: String { get { "" } set {} }
    open override var threadIdentifier: String { get { "" } set {} }
    open var categoryIdentifier = ""
    open override var userInfo: [AnyHashable: Any] { get { [:] } set {} }
    open var relevanceScore: Double = 0
    open var interruptionLevel: UNNotificationInterruptionLevel = .active
    open var sound: UNNotificationSound?
}
open class UNNotificationTrigger: NSObject, @unchecked Sendable {}
open class UNNotificationRequest: NSObject, @unchecked Sendable {
    public init(identifier: String, content: UNNotificationContent, trigger: UNNotificationTrigger?) {}
    open var identifier: String { "" }
    open var content: UNNotificationContent { UNNotificationContent() }
}
open class UNNotification: NSObject, @unchecked Sendable {
    open var request: UNNotificationRequest { UNNotificationRequest(identifier: "", content: UNNotificationContent(), trigger: nil) }
    open var date: Date { Date() }
}
open class UNNotificationResponse: NSObject, @unchecked Sendable {
    open var actionIdentifier: String { "" }
    open var notification: UNNotification { UNNotification() }
}
public let UNNotificationDefaultActionIdentifier = "com.apple.UNNotificationDefaultActionIdentifier"
public let UNNotificationDismissActionIdentifier = "com.apple.UNNotificationDismissActionIdentifier"
open class UNNotificationAction: NSObject {}
public struct UNNotificationCategoryOptions: OptionSet, Sendable { public let rawValue: UInt; public init(rawValue: UInt) { self.rawValue = rawValue }; public static let customDismissAction = UNNotificationCategoryOptions(rawValue: 1), hiddenPreviewsShowTitle = UNNotificationCategoryOptions(rawValue: 4) }
open class UNNotificationCategory: NSObject, @unchecked Sendable {
    public init(identifier: String, actions: [UNNotificationAction], intentIdentifiers: [String], hiddenPreviewsBodyPlaceholder: String, options: UNNotificationCategoryOptions = []) {}
    public init(identifier: String, actions: [UNNotificationAction], intentIdentifiers: [String], options: UNNotificationCategoryOptions = []) {}
    open var identifier: String { "" }
}
public protocol UNUserNotificationCenterDelegate: NSObjectProtocol {}
open class UNUserNotificationCenter: NSObject, @unchecked Sendable {
    open class func current() -> UNUserNotificationCenter { UNUserNotificationCenter() }
    weak open var delegate: (any UNUserNotificationCenterDelegate)?
    open func setNotificationCategories(_ categories: Set<UNNotificationCategory>) {}
    open func getNotificationCategories(completionHandler: @escaping @Sendable (Set<UNNotificationCategory>) -> Void) {}
    open func getNotificationSettings(completionHandler: @escaping @Sendable (UNNotificationSettings) -> Void) {}
    open func notificationSettings() async -> UNNotificationSettings { UNNotificationSettings() }
    open func requestAuthorization(options: UNAuthorizationOptions = []) async throws -> Bool { true }
    open func requestAuthorization(options: UNAuthorizationOptions = [], completionHandler: @escaping @Sendable (Bool, (any Error)?) -> Void) {}
    open func add(_ request: UNNotificationRequest, withCompletionHandler completionHandler: (@Sendable ((any Error)?) -> Void)? = nil) {}
    open func add(_ request: UNNotificationRequest) async throws {}
    open func getDeliveredNotifications(completionHandler: @escaping @Sendable ([UNNotification]) -> Void) {}
    open func deliveredNotifications() async -> [UNNotification] { [] }
    open func removeDeliveredNotifications(withIdentifiers identifiers: [String]) {}
    open func removePendingNotificationRequests(withIdentifiers identifiers: [String]) {}
    open func removeAllDeliveredNotifications() {}
}
