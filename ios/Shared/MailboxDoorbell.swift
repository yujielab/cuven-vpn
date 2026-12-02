import Foundation

/// The mailbox doorbell (SPEC8-mailbox): a Darwin notification without data, named from K
/// (`Mailbox.doorbellName`). The app rings it after writing a request, so the extension answers at
/// once instead of at its next 5-second check. Whether the Network Extension sandbox delivers it
/// is not verified on a device; the extension's poll does not depend on it.
enum MailboxDoorbell {
    static func ring(_ name: String) {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(), CFNotificationName(name as CFString), nil, nil, true
        )
    }
}

/// Watches the doorbell in the extension until `cancel`. The handler runs on whichever thread the
/// notification center calls back on, so it should only hand the work to its own queue.
///
/// The C callback cannot capture context. It finds the handlers by the notification's name in a
/// locked table, so a callback that races with `cancel` finds nothing instead of a freed object.
final class MailboxDoorbellObserver: @unchecked Sendable {
    /// The handlers of every live observer, by notification name and token.
    private final class Registry: @unchecked Sendable {
        let lock = NSLock()
        var handlers: [String: [UInt: @Sendable () -> Void]] = [:]
    }

    private static let registry = Registry()

    private let name: String
    /// A unique address that identifies this registration to the notification center; never
    /// dereferenced.
    private let token: UnsafeMutableRawPointer
    private var cancelled = false

    init(name: String, handler: @escaping @Sendable () -> Void) {
        self.name = name
        token = UnsafeMutableRawPointer.allocate(byteCount: 1, alignment: 1)
        let id = UInt(bitPattern: token)
        Self.registry.lock.lock()
        Self.registry.handlers[name, default: [:]][id] = handler
        Self.registry.lock.unlock()
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(), UnsafeRawPointer(token),
            { _, _, name, _, _ in
                guard let name = name?.rawValue as String? else { return }
                MailboxDoorbellObserver.ring(name)
            },
            name as CFString, nil, .deliverImmediately
        )
    }

    deinit {
        cancel()
        token.deallocate()
    }

    /// Stops watching. Safe to call more than once.
    func cancel() {
        guard !cancelled else { return }
        cancelled = true
        CFNotificationCenterRemoveObserver(
            CFNotificationCenterGetDarwinNotifyCenter(), UnsafeRawPointer(token), CFNotificationName(name as CFString), nil
        )
        let registry = Self.registry
        registry.lock.lock()
        registry.handlers[name]?[UInt(bitPattern: token)] = nil
        if registry.handlers[name]?.isEmpty == true { registry.handlers[name] = nil }
        registry.lock.unlock()
    }

    private static func ring(_ name: String) {
        registry.lock.lock()
        let found = registry.handlers[name].map { Array($0.values) } ?? []
        registry.lock.unlock()
        for handler in found { handler() }
    }
}
