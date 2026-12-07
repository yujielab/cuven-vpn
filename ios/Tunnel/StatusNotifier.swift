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
    private var machine: StatusNoticeMachine
    private let poster = StatusNotificationPoster()
    /// The extension's own defaults: repeat limits for notices posted as the tunnel ends.
    private let gate = TerminalNoticeGate()
    /// The extension's own defaults: the alert times of this and earlier processes.
    private let budget: AlertBudgetStore
    /// The machine's alert times as last saved, on its clock.
    private var savedAlerts: [TimeInterval]
    /// The extension's own copy of the preferences, which outlives the saved configuration's.
    private let cache = NotificationPreferencesStore()
    private var timer: DispatchWorkItem?

    /// Restores the alerts of the last hour, so a restarted extension keeps the budget. Stored
    /// wall-clock times move to the machine's uptime clock (`mono = now - (wallNow - wall)`); they
    /// may come out negative, which only means before this boot.
    init(queue: DispatchQueue) {
        self.queue = queue
        let budget = AlertBudgetStore()
        self.budget = budget
        let wallNow = Date()
        let now = Self.now()
        let restored = budget.load(now: wallNow).map { now - (wallNow.timeIntervalSince1970 - $0) }
        machine = StatusNoticeMachine(alerts: restored)
        savedAlerts = machine.alertTimes
    }

    /// A session is open in the machine (between `.started` and its end).
    var tracking: Bool { machine.isActive }

    /// Loads the newest of the saved configuration's copy and the cache. Before the first unlock
    /// the cache is unreadable and the configuration's copy is used.
    func loadPreferences(from configuration: NEVPNProtocol?) {
        loadPreferences(values: (configuration as? NETunnelProviderProtocol)?.providerConfiguration)
    }

    /// The same from a start's configuration values (the keychain mirror's on a re-signed install).
    func loadPreferences(values: [String: Any]?) {
        let saved = (values?[TunnelConfiguration.notificationsKey] as? Data)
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

    /// TunnelCrack LocalNet on the current network: posted directly (it is not part of the connection
    /// state machine), at most once an hour, and only when the user allows it.
    func localNetworkExposed() {
        guard machine.preferences.allows(.localNetwork) else { return }
        let notice = StatusNoticeCopy.localNetwork()
        if let key = notice.repeatKey, !gate.admit(key: key, interval: notice.repeatInterval) { return }
        poster.post(notice) {}
    }

    /// Feeds one event to the machine and carries out its actions. `completion`, if any, runs on
    /// the queue once every resulting post has reached the system, or after 2 s; at once when
    /// nothing is posted.
    func send(_ event: StatusEvent, completion: (() -> Void)? = nil) {
        let now = Self.now()
        let actions = machine.handle(event, at: now)
        saveAlertsIfChanged(at: now)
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

    /// Stores the machine's alert times as wall-clock times when they changed. Not cleared when a
    /// connection holds (see `AlertBudgetStore`).
    private func saveAlertsIfChanged(at now: TimeInterval) {
        let alerts = machine.alertTimes
        guard alerts != savedAlerts else { return }
        savedAlerts = alerts
        let wallNow = Date().timeIntervalSince1970
        budget.save(alerts.map { wallNow - (now - $0) })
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
    /// DESIGN5-notify §1.2. `NEProviderStopReason` is not frozen, so new reasons count as system
    /// stops. Only reasons iOS delivers are named: `.userLogout` and `.userSwitch` exist only on
    /// macOS and fall to `default:` like any other. Whether iOS reports `.none` for a disconnect
    /// in Control Center or Settings is a device check (README).
    init(_ reason: NEProviderStopReason) {
        switch reason {
        case .userInitiated:
            self = .user
        case .superceded, .configurationDisabled, .configurationRemoved:
            self = .replaced
        case .appUpdate, .sleep:
            self = .silent
        default:
            self = .system
        }
    }
}

/// Posts and removes the single `cuven.status` notice. The app asks for permission and registers
/// the category (`StatusNotificationIDs`); the extension only checks permission before each post
/// and does nothing unless the app is allowed.
final class StatusNotificationPoster: Sendable {
    /// Adds or replaces the notice. `completion` runs exactly once, after the system took the
    /// request or when nothing is posted. Errors are ignored, never logged.
    func post(_ notice: StatusNotice, completion: @escaping @Sendable () -> Void) {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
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
            content.threadIdentifier = StatusNotificationIDs.thread
            content.categoryIdentifier = StatusNotificationIDs.category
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
                identifier: StatusNotificationIDs.identifier, content: content, trigger: nil
            )
            UNUserNotificationCenter.current().add(request) { _ in
                completion()
            }
        }
    }

    func remove() {
        let center = UNUserNotificationCenter.current()
        center.removeDeliveredNotifications(withIdentifiers: [StatusNotificationIDs.identifier])
        center.removePendingNotificationRequests(withIdentifiers: [StatusNotificationIDs.identifier])
    }
}
