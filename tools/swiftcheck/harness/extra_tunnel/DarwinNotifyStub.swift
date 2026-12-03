// Typecheck-only stand-in for CoreFoundation's Darwin notify center (iOS SDK Swift signatures),
// which swift-corelibs-foundation does not expose.
import Foundation
typealias CFString = NSString
typealias CFDictionary = NSDictionary
final class CFNotificationCenter {}
struct CFNotificationName: Hashable, RawRepresentable {
    var rawValue: CFString
    init(_ rawValue: CFString) { self.rawValue = rawValue }
    init(rawValue: CFString) { self.rawValue = rawValue }
}
// Imported C functions take a @convention(c) callback; a plain Swift function type stands in here,
// since the CF types are not C-representable on Linux. The app passes a non-capturing literal.
typealias CFNotificationCallback = (
    CFNotificationCenter?, UnsafeMutableRawPointer?, CFNotificationName?, UnsafeRawPointer?, CFDictionary?
) -> Void
enum CFNotificationSuspensionBehavior: Int { case drop = 1, coalesce, hold, deliverImmediately }
func CFNotificationCenterGetDarwinNotifyCenter() -> CFNotificationCenter! { CFNotificationCenter() }
func CFNotificationCenterAddObserver(
    _ center: CFNotificationCenter!, _ observer: UnsafeRawPointer!, _ callBack: CFNotificationCallback!,
    _ name: CFString!, _ object: UnsafeRawPointer!, _ suspensionBehavior: CFNotificationSuspensionBehavior
) {}
func CFNotificationCenterRemoveObserver(
    _ center: CFNotificationCenter!, _ observer: UnsafeRawPointer!, _ name: CFNotificationName!, _ object: UnsafeRawPointer!
) {}
func CFNotificationCenterPostNotification(
    _ center: CFNotificationCenter!, _ name: CFNotificationName!, _ object: UnsafeRawPointer!,
    _ userInfo: CFDictionary!, _ deliverImmediately: Bool
) {}
