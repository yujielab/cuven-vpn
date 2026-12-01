import Foundation
import NetworkExtension
import UserNotifications

/// The tunnel extension's status notifications (DESIGN5-notify §4). It feeds provider events to
/// `StatusNoticeMachine` (Shared/NotificationPreferences.swift) and carries out its actions on the
/// single `cuven.status` notice. Every method runs on the provider's state queue; nothing waits
/// on UserNotifications there, and nothing about notices is logged.
///
/// Notices only observe the tunnel: nothing here changes reconnects, routes or fail-closed
/// behaviour. Without the user's opt-in (master switch off, the default) it posts nothing.
final class StatusNotifier {
    /// The longest a stop or failed start waits for its notice to reach the system.
    private static let postWait: DispatchTimeInterval = .seconds(2)

    private let queue: DispatchQueue
    private var machine = StatusNoticeMachine()
    private let poster = StatusNotificationPoster()
    /// The extension's own defaults: repeat limits for notices posted as the tunnel ends.
    private let gate = TerminalNoticeGate()
    /// The extension's own copy of the preferences, which outlives the saved configuration's.
    private let cache = NotificationPreferencesStore()
    private var timer: DispatchWorkItem?

    init(queue: DispatchQueue) {
        self.queue = queue
    }

    /// A session is open in the machine (between `.started` and its end).
    var tracking: Bool { machine.isActive }

    /// Loads the newest of the saved configuration's copy and the cache. Before the first unlock
    /// the cache is unreadable and the configuration's copy is used.
    func loadPreferences(from configuration: NEVPNProtocol?) {
        let saved = ((configuration as? NETunnelProviderProtocol)?
            .providerConfiguration?[TunnelConfiguration.notificationsKey] as? Data)
            .flatMap(NotificationPreferences.decode)
        let cached = cache.load()
        let newest = NotificationPreferences.newest(machine.preferences, saved, cached)
        if newest.revision > 0, newest != cached {
            cache.save(newest)
        }
        send(.preferences(newest))
    }

    /// Answers a `cuven.notify.` provider message.
    func reply(to message: NotificationMessage) -> Data {
        switch message {
        case .preferences(let preferences):
            if preferences.revision >= machine.preferences.revision {
                cache.save(preferences)
                send(.preferences(preferences))
            }
            return NotificationMessage.preferencesReply(revision: machine.preferences.revision)
        case .stopIntent:
            send(.stopIntent)
            return NotificationMessage.stopIntentReply
        }
    }

    /// Reports the end of a start. Opens a session first when the start failed before the
    /// profile could be read.
    func startFailed(_ category: StartFailureCategory?, origin: StartOrigin, completion: @escaping () -> Void) {
        if !tracking {
            send(.started(origin: origin, alwaysOn: false))
        }
        send(.startFailed(category), completion: completion)
    }

    /// Feeds one event to the machine and carries out its actions. `completion`, if any, runs on
    /// the queue once every resulting post has reached the system, or after 2 s; at once when
    /// nothing is posted.
    func send(_ event: StatusEvent, completion: (() -> Void)? = nil) {
        let actions = machine.handle(event, at: Self.now())
        let group = DispatchGroup()
        var posting = false
        for action in actions {
            switch action {
            case .post(let notice):
                if let key = notice.repeatKey, !gate.admit(key: key, interval: notice.repeatInterval) {
                    continue
                }
                posting = true
                group.enter()
                poster.post(notice) { group.leave() }
            case .remove:
                poster.remove()
            case .connectionConfirmed:
                // Only a user who set notifications up can have repeat limits stored.
                if machine.preferences.revision > 0 {
                    gate.reset()
                }
            }
        }
        scheduleTick()
        guard let completion else { return }
        guard posting else {
            completion()
            return
        }
        let once = Once(completion)
        group.notify(queue: queue) { once.run() }
        queue.asyncAfter(deadline: .now() + Self.postWait) { once.run() }
    }

    private func scheduleTick() {
        timer?.cancel()
        timer = nil
        guard let deadline = machine.nextDeadline else { return }
        let item = DispatchWorkItem { [weak self] in
            self?.send(.tick)
        }
        timer = item
        // A millisecond late, so the machine never sees the tick a hair before its deadline.
        let nanoseconds = (max(deadline, 0) + 0.001) * 1e9
        queue.asyncAfter(deadline: DispatchTime(uptimeNanoseconds: UInt64(nanoseconds)), execute: item)
    }

    /// The machine's clock: the same monotonic uptime as the queue's timers.
    private static func now() -> TimeInterval {
        Double(DispatchTime.now().uptimeNanoseconds) / 1e9
    }

    /// Runs its closure the first time only; used on the serial queue.
    private final class Once: @unchecked Sendable {
        private var action: (() -> Void)?

        init(_ action: @escaping () -> Void) {
            self.action = action
        }

        func run() {
            let pending = action
            action = nil
            pending?()
        }
    }
}

extension StopCause {
    /// DESIGN5-notify §1.2. `NEProviderStopReason` is not frozen, so new reasons count as system stops.
    init(_ reason: NEProviderStopReason) {
        switch reason {
        case .userInitiated:
            self = .user
        case .superceded, .configurationDisabled, .configurationRemoved:
            self = .replaced
        case .appUpdate, .sleep, .userLogout, .userSwitch:
            self = .silent
        default:
            self = .system
        }
    }
}

/// Posts and removes the single `cuven.status` notice. The app asks for permission; the
/// extension only checks it before each post and does nothing unless the app is allowed.
final class StatusNotificationPoster: @unchecked Sendable {
    static let identifier = "cuven.status"
    static let threadIdentifier = "cuven.status"
    static let categoryIdentifier = "cuven.status"

    /// Touched only on the provider's state queue.
    private var categoryRegistered = false

    /// The one category, whose hidden-preview text says only 「状态有更新」.
    static func category() -> UNNotificationCategory {
        UNNotificationCategory(
            identifier: categoryIdentifier, actions: [], intentIdentifiers: [],
            hiddenPreviewsBodyPlaceholder: StatusNoticeCopy.hiddenPreviewsPlaceholder, options: []
        )
    }

    /// Adds or replaces the notice. `completion` runs exactly once, after the system took the
    /// request or when nothing is posted. Errors are ignored, never logged.
    func post(_ notice: StatusNotice, completion: @escaping @Sendable () -> Void) {
        let center = UNUserNotificationCenter.current()
        if !categoryRegistered {
            center.setNotificationCategories([Self.category()])
            categoryRegistered = true
        }
        center.getNotificationSettings { settings in
            switch settings.authorizationStatus {
            case .authorized, .provisional, .ephemeral:
                break
            default:
                completion()
                return
            }
            let content = UNMutableNotificationContent()
            content.title = notice.title
            content.body = notice.body
            content.threadIdentifier = StatusNotificationPoster.threadIdentifier
            content.categoryIdentifier = StatusNotificationPoster.categoryIdentifier
            content.userInfo = ["kind": notice.kind.rawValue]
            content.relevanceScore = notice.relevance
            switch notice.level {
            case .passive:
                content.interruptionLevel = .passive
            case .active:
                content.interruptionLevel = .active
            case .urgent:
                content.interruptionLevel = settings.timeSensitiveSetting == .enabled ? .timeSensitive : .active
            }
            content.sound = notice.sound ? UNNotificationSound.default : nil
            let request = UNNotificationRequest(
                identifier: StatusNotificationPoster.identifier, content: content, trigger: nil
            )
            UNUserNotificationCenter.current().add(request) { _ in
                completion()
            }
        }
    }

    func remove() {
        let center = UNUserNotificationCenter.current()
        center.removeDeliveredNotifications(withIdentifiers: [Self.identifier])
        center.removePendingNotificationRequests(withIdentifiers: [Self.identifier])
    }
}
