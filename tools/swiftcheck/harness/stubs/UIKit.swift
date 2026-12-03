import Foundation
public enum UIUserInterfaceStyle: Int { case unspecified, light, dark }
public enum UIAccessibilityContrast: Int { case unspecified = -1, normal, high }
open class UITraitCollection: NSObject {
    open var userInterfaceStyle: UIUserInterfaceStyle { .unspecified }
    open var accessibilityContrast: UIAccessibilityContrast { .unspecified }
}
open class UIColor: NSObject {
    public init(red: CGFloat, green: CGFloat, blue: CGFloat, alpha: CGFloat) {}
    public init(dynamicProvider: @escaping (UITraitCollection) -> UIColor) {}
    public init(white: CGFloat, alpha: CGFloat) {}
    open class var black: UIColor { UIColor(white: 0, alpha: 1) }
    open class var white: UIColor { UIColor(white: 1, alpha: 1) }
    open class var clear: UIColor { UIColor(white: 0, alpha: 0) }
}
open class UIImage: NSObject {
    public init?(named: String) {}
    public init(cgImage: CGImageStub) {}
}
public final class CGImageStub {}
open class UIResponder: NSObject {}
open class UIView: UIResponder {
    public override init() {}
    public init(frame: CGRect) {}
    open var bounds: CGRect = .zero
    open var frame: CGRect = .zero
    open var backgroundColor: UIColor?
    open var overrideUserInterfaceStyle: UIUserInterfaceStyle = .unspecified
    open var accessibilityElementsHidden = false
    open var isHidden = false
    open func layoutSubviews() {}
    open func setNeedsLayout() {}
}
// iOS 2.0+: UIViewController (the parts the app uses).
open class UIViewController: UIResponder {
    public override init() {}
    open var view: UIView! { UIView() }
}
// iOS 13.0+: `UIWindow(windowScene:)`; `windowLevel`, `rootViewController` (iOS 2.0+). `isHidden` is UIView's.
open class UIWindow: UIView {
    public init(windowScene: UIWindowScene) { super.init() }
    open var windowLevel: UIWindow.Level = .normal
    open var rootViewController: UIViewController?
}
extension UIWindow {
    // UIWindowLevel (NS_TYPED_EXTENSIBLE_ENUM over CGFloat) as `UIWindow.Level`.
    public struct Level: Hashable, Equatable, RawRepresentable, @unchecked Sendable {
        public var rawValue: CGFloat
        public init(rawValue: CGFloat) { self.rawValue = rawValue }
        public init(_ rawValue: CGFloat) { self.rawValue = rawValue }
        public static let normal = Level(rawValue: 0)
        public static let statusBar = Level(rawValue: 1000)
        public static let alert = Level(rawValue: 2000)
    }
}
public func + (lhs: UIWindow.Level, rhs: CGFloat) -> UIWindow.Level { UIWindow.Level(rawValue: lhs.rawValue + rhs) }
open class UIScene: UIResponder {}
// iOS 13.0+: the scene lifecycle notifications.
extension UIScene {
    public static let willConnectNotification = Notification.Name("UISceneWillConnectNotification")
    public static let didDisconnectNotification = Notification.Name("UISceneDidDisconnectNotification")
    public static let didActivateNotification = Notification.Name("UISceneDidActivateNotification")
    public static let willDeactivateNotification = Notification.Name("UISceneWillDeactivateNotification")
    public static let willEnterForegroundNotification = Notification.Name("UISceneWillEnterForegroundNotification")
    public static let didEnterBackgroundNotification = Notification.Name("UISceneDidEnterBackgroundNotification")
}
open class UIWindowScene: UIScene { open var windows: [UIWindow] { [] } }
open class UIApplication: UIResponder {
    open class var shared: UIApplication { UIApplication() }
    open var connectedScenes: Set<UIScene> { [] }
    public struct LaunchOptionsKey: Hashable, RawRepresentable { public var rawValue: String; public init(rawValue: String) { self.rawValue = rawValue } }
    // iOS 8.0+: UIApplicationExtensionPointIdentifier as `UIApplication.ExtensionPointIdentifier`.
    public struct ExtensionPointIdentifier: Hashable, RawRepresentable, @unchecked Sendable {
        public var rawValue: String
        public init(rawValue: String) { self.rawValue = rawValue }
        public static let keyboard = ExtensionPointIdentifier(rawValue: "com.apple.keyboard-service")
    }
    public static let openSettingsURLString = "app-settings:"
    public static let openNotificationSettingsURLString = "app-settings:notifications"
    open func open(_ url: URL, options: [AnyHashable: Any] = [:], completionHandler: ((Bool) -> Void)? = nil) {}
}
// iOS SDK: `@MainActor public protocol UIApplicationDelegate : NSObjectProtocol`.
@MainActor public protocol UIApplicationDelegate: NSObjectProtocol {}
public extension UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool { true }
}
public enum UIAccessibility {
    public struct Notification: Equatable { public let rawValue: UInt32; public static let announcement = Notification(rawValue: 1); public static let screenChanged = Notification(rawValue: 2); public static let layoutChanged = Notification(rawValue: 3) }
    public static var isVoiceOverRunning: Bool { false }
    public static var isReduceMotionEnabled: Bool { false }
    public static func post(notification: Notification, argument: Any?) {}
}
open class UIImpactFeedbackGenerator: NSObject {
    public enum FeedbackStyle: Int { case light, medium, heavy, soft, rigid }
    public init(style: FeedbackStyle) {}
    open func impactOccurred() {}
}
public enum UIUserInterfaceIdiom: Int { case unspecified = -1, phone, pad, tv, carPlay, mac = 5, vision = 6 }
open class UIDevice: NSObject {
    open class var current: UIDevice { UIDevice() }
    open var userInterfaceIdiom: UIUserInterfaceIdiom { .phone }
}
// Foundation on Darwin declares this; the Linux toolchain's Foundation does not.
extension ProcessInfo { public var isiOSAppOnMac: Bool { false } }

public enum UIKeyboardType: Int, Sendable {
    case `default`, asciiCapable, numbersAndPunctuation, URL, numberPad, phonePad, namePhonePad, emailAddress, decimalPad, twitter, webSearch, asciiCapableNumberPad
}
public struct UITextContentType: Hashable, Sendable {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public static let URL = UITextContentType(rawValue: "URL")
    public static let username = UITextContentType(rawValue: "username")
}
// iOS 3.0+: `open class UIPasteboard : NSObject { open class var general: UIPasteboard { get }; open var string: String? }`
open class UIPasteboard: NSObject {
    open class var general: UIPasteboard { UIPasteboard() }
    open var string: String?
    // iOS 10.0+: `open func setItems(_ items: [[String : Any]], options: [UIPasteboard.OptionsKey : Any] = [:])`
    open func setItems(_ items: [[String: Any]], options: [UIPasteboard.OptionsKey: Any] = [:]) {}
}
// iOS 10.0+: UIPasteboardOption (NS_TYPED_ENUM) as `UIPasteboard.OptionsKey`, with `.expirationDate` and `.localOnly`.
extension UIPasteboard {
    public struct OptionsKey: Hashable, Equatable, RawRepresentable, @unchecked Sendable {
        public var rawValue: String
        public init(rawValue: String) { self.rawValue = rawValue }
        public init(_ rawValue: String) { self.rawValue = rawValue }
        public static let expirationDate = OptionsKey(rawValue: "com.apple.UIKit.pboard.expirationDate")
        public static let localOnly = OptionsKey(rawValue: "com.apple.UIKit.pboard.localOnly")
    }
}
// iOS 11.0+: `NSAttributedString.Key.accessibilitySpeechQueueAnnouncement` (UIAccessibilitySpeechAttributeQueueAnnouncement).
extension NSAttributedString.Key {
    public static let accessibilitySpeechQueueAnnouncement = NSAttributedString.Key("UIAccessibilitySpeechAttributeQueueAnnouncement")
}
