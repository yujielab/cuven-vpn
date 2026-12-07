import Foundation

// Status notifications (DESIGN5-notify), the parts both targets share: the user's preferences and
// how they travel to the extension, the cross-process repeat limit, and the pure state machine
// that decides what the single `cuven.status` notice shows. The tunnel extension drives the
// machine and posts its notices (Tunnel/StatusNotifier.swift). Everything here is Foundation
// only and takes time as plain numbers, so the app's tests can run it.
//
// Privacy: notices are fixed generic text. Nothing here can carry a host, address, profile name,
// key or error string, and nothing is logged.

extension TunnelConfiguration {
    /// providerConfiguration key: JSON `NotificationPreferences`. Not part of `VPNProfile`, so a
    /// change never makes the draft dirty and never restarts the tunnel.
    static let notificationsKey = "Notifications"
    /// startVPNTunnel option key. Its value is `appStartOrigin` when the app starts the tunnel;
    /// on-demand starts and the iOS Settings toggle pass no options.
    static let startOriginKey = "cuven.origin"
    static let appStartOrigin = "app"
}

/// The identifiers of the single status notice. The extension posts with them; the app removes
/// the notice by `identifier` and registers the category (Shell/AppDelegate.swift), because
/// `setNotificationCategories` replaces the app's whole set.
enum StatusNotificationIDs {
    static let identifier = "cuven.status"
    static let thread = "cuven.status"
    static let category = "cuven.status"
}

/// The kinds of status notice, each with its own switch in 通用 › 通知.
enum StatusNoticeKind: String, CaseIterable, Sendable {
    case reconnecting, blocking, restored, unexpectedStop, alwaysOnPaused, startFailed, tcpFallback
    /// TunnelCrack LocalNet: the user allows the local network and the current Wi-Fi's "LAN" is
    /// routable, so local traffic may bypass until the app saves the configuration again.
    case localNetwork
}

// MARK: - Preferences

struct NotificationPreferences: Equatable, Sendable {
    /// The largest encoded form the decoder accepts.
    static let maxEncodedBytes = 1024
    private static let maxDisabledEntries = 16

    /// The master switch; off until the user turns it on.
    var enabled = false
    /// Kinds turned off; every kind is on by default.
    var disabled: Set<StatusNoticeKind> = []
    /// Assigned by the app and strictly increasing; the newest copy wins.
    var revision: UInt64 = 0

    func allows(_ kind: StatusNoticeKind) -> Bool {
        enabled && !disabled.contains(kind)
    }

    private struct Wire: Codable {
        var v: Int
        var on: Bool
        var off: [String]?
        var rev: UInt64
    }

    /// `{"off":[…],"on":true,"rev":…,"v":1}` with sorted keys.
    func encoded() -> Data {
        let wire = Wire(v: 1, on: enabled, off: disabled.map(\.rawValue).sorted(), rev: revision)
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return (try? encoder.encode(wire)) ?? Data()
    }

    /// Rejects oversized input, another version, a missing or non-Bool `on`, a missing `rev` and
    /// more than 16 `off` entries. Unknown kinds in `off` are ignored, so a newer app can talk to
    /// an older extension.
    static func decode(_ data: Data) -> NotificationPreferences? {
        guard !data.isEmpty, data.count <= maxEncodedBytes,
              let wire = try? JSONDecoder().decode(Wire.self, from: data),
              wire.v == 1, (wire.off?.count ?? 0) <= maxDisabledEntries else { return nil }
        let disabled = Set((wire.off ?? []).compactMap(StatusNoticeKind.init(rawValue:)))
        return NotificationPreferences(enabled: wire.on, disabled: disabled, revision: wire.rev)
    }

    /// The candidate with the highest revision (the first one on a tie); defaults when all are nil.
    static func newest(_ candidates: NotificationPreferences?...) -> NotificationPreferences {
        var best: NotificationPreferences?
        for case let candidate? in candidates {
            if let current = best, current.revision >= candidate.revision { continue }
            best = candidate
        }
        return best ?? NotificationPreferences()
    }
}

/// The preferences in a process's own defaults: the app's copy, or the extension's cache.
struct NotificationPreferencesStore {
    static let storageKey = "NotificationPreferences"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    func load() -> NotificationPreferences? {
        defaults.data(forKey: Self.storageKey).flatMap(NotificationPreferences.decode)
    }

    func save(_ preferences: NotificationPreferences) {
        defaults.set(preferences.encoded(), forKey: Self.storageKey)
    }
}

/// The provider messages of the status notifications. Every name starts with `cuven.notify.`.
enum NotificationMessage: Equatable {
    /// `"cuven.notify.prefs\n" + JSON`. Reply: `"ok <applied revision>"`.
    case preferences(NotificationPreferences)
    /// `"cuven.notify.stop-intent"`: the app is about to stop the tunnel itself. Reply: `"ok"`.
    case stopIntent

    static let preferencesPrefix = "cuven.notify.prefs\n"
    static let stopIntentName = "cuven.notify.stop-intent"

    /// nil for anything that is not one of these messages.
    static func decode(_ data: Data) -> NotificationMessage? {
        if data == Data(stopIntentName.utf8) {
            return .stopIntent
        }
        let prefix = Data(preferencesPrefix.utf8)
        guard data.count > prefix.count, data.starts(with: prefix),
              let preferences = NotificationPreferences.decode(Data(data.dropFirst(prefix.count))) else {
            return nil
        }
        return .preferences(preferences)
    }

    func encoded() -> Data {
        switch self {
        case .preferences(let preferences):
            return Data(Self.preferencesPrefix.utf8) + preferences.encoded()
        case .stopIntent:
            return Data(Self.stopIntentName.utf8)
        }
    }

    static func preferencesReply(revision: UInt64) -> Data {
        Data("ok \(revision)".utf8)
    }

    static let stopIntentReply = Data("ok".utf8)
}

/// When the app sends the preferences to a running extension again.
enum NotificationDelivery {
    /// The live message can fail (timeout, busy extension, app suspended mid-send), and under
    /// 始终开启 the tunnel is rarely down, so the saved configuration's copy may not be read for
    /// days. The app therefore resends while the tunnel is connected and the extension has not
    /// acknowledged (`"ok <rev>"`) the current revision. Preferences never set up (revision 0)
    /// are never sent.
    static func needsResend(current: UInt64, applied: UInt64, connected: Bool) -> Bool {
        connected && current > 0 && current > applied
    }
}

/// Limits notices posted as a tunnel ends across extension processes: under 始终开启 iOS starts a
/// new process after each failed start, so an in-memory limit cannot stop repeats. Stores only
/// keys such as `startFailed.credential` with wall-clock times, pruned after 24 h.
struct TerminalNoticeGate {
    static let storageKey = "StatusNoticeLog"
    private static let retention: TimeInterval = 24 * 3600
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// Records `key` and returns true when it was not admitted within `interval`. A stored time
    /// in the future (the clock changed) counts as expired.
    func admit(key: String, interval: TimeInterval, now: Date = Date()) -> Bool {
        let time = now.timeIntervalSince1970
        var log: [String: Double] = [:]
        for (storedKey, value) in defaults.dictionary(forKey: Self.storageKey) ?? [:] {
            guard let stored = (value as? NSNumber)?.doubleValue ?? (value as? Double),
                  stored <= time, time - stored < Self.retention else { continue }
            log[storedKey] = stored
        }
        if let last = log[key], time - last < interval {
            defaults.set(log, forKey: Self.storageKey)
            return false
        }
        log[key] = time
        defaults.set(log, forKey: Self.storageKey)
        return true
    }

    func reset() {
        defaults.removeObject(forKey: Self.storageKey)
    }
}

/// The alert budget (at most 4 alerting posts an hour) across extension processes: a crashed or
/// jetsammed extension that 始终开启 restarts would otherwise alert again at once. Stores at most
/// 4 wall-clock times (seconds since 1970) of alerting posts. They are not cleared when a
/// connection holds: the in-process budget is not either, and clearing would let a crash and
/// flap loop exceed 4 alerts an hour.
struct AlertBudgetStore {
    static let storageKey = "StatusNoticeAlerts"
    static let capacity = StatusNoticeMachine.Timing.standard.alertBudget
    static let window = StatusNoticeMachine.Timing.standard.alertWindow
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// The stored times within the last hour, oldest first. Times in the future (the clock
    /// changed) and anything that is not a number are dropped.
    func load(now: Date = Date()) -> [TimeInterval] {
        let time = now.timeIntervalSince1970
        let stored = (defaults.array(forKey: Self.storageKey) ?? []).compactMap { value -> Double? in
            (value as? NSNumber)?.doubleValue ?? (value as? Double)
        }
        let recent = stored.filter { $0.isFinite && $0 <= time && time - $0 < Self.window }.sorted()
        return Array(recent.suffix(Self.capacity))
    }

    /// Replaces the stored times with the newest 4 of `times`.
    func save(_ times: [TimeInterval]) {
        defaults.set(Array(times.filter(\.isFinite).sorted().suffix(Self.capacity)), forKey: Self.storageKey)
    }
}

// MARK: - State machine

enum StartOrigin: Sendable, Equatable { case app, system }

enum StartFailureCategory: String, CaseIterable, Sendable, Equatable {
    case configuration, credential, systemSettings, unreachable
}

/// Why the tunnel stopped, from `NEProviderStopReason` (mapped in the extension).
enum StopCause: String, Sendable, Equatable {
    /// From Cuven Solomon, iOS Settings or Control Center; the stop intent tells them apart.
    case user
    /// Another VPN, or the configuration was disabled or removed.
    case replaced
    /// iOS ended the tunnel for another reason.
    case system
    /// App update or sleep: nothing to report.
    case silent
}

/// The carrier as the notices see it: `.tcp` when the TCP carrier replaced the one the user
/// expects, `.quic` for any other.
enum TunnelCarrier: Sendable, Equatable {
    case quic, tcp

    /// The event for the core's live carrier ("https3", "tcp", "udp", "hy2"); nil for "" or nil
    /// (no carrier while the core reconnects it, or unknown). `preferTCP`: the user chose TCP
    /// (优先 TCP), so it is the expected carrier and maps to `.quic`, which also removes a TCP
    /// notice left from earlier.
    init?(reported carrier: String?, preferTCP: Bool) {
        guard let carrier, !carrier.isEmpty else { return nil }
        self = carrier == "tcp" && !preferTCP ? .tcp : .quic
    }
}

enum StatusEvent: Equatable, Sendable {
    case started(origin: StartOrigin, alwaysOn: Bool)
    case connected
    case connectionLost
    case failClosedStart
    case network(available: Bool)
    case carrier(TunnelCarrier)
    case stopIntent
    case stopped(StopCause)
    /// nil: the start ended without anything to report (a stop in progress, or the device has
    /// not been unlocked since it started).
    case startFailed(StartFailureCategory?)
    case preferences(NotificationPreferences)
    case tick
}

struct StatusNotice: Equatable, Sendable {
    enum Level: Sendable, Equatable { case passive, active, urgent }

    let kind: StatusNoticeKind
    let title: String
    let body: String
    let level: Level
    let sound: Bool
    let relevance: Double
    /// Notices posted as the tunnel ends repeat at most once per interval across extension
    /// processes (TerminalNoticeGate). nil: no cross-process limit.
    let repeatKey: String?
    let repeatInterval: TimeInterval

    /// The same notice as a quiet in-place update.
    var silenced: StatusNotice {
        StatusNotice(
            kind: kind, title: title, body: body, level: .passive, sound: false, relevance: relevance,
            repeatKey: repeatKey, repeatInterval: repeatInterval
        )
    }
}

enum StatusAction: Equatable, Sendable {
    /// Add or replace the single `cuven.status` notice.
    case post(StatusNotice)
    /// Remove the delivered and pending `cuven.status` notice.
    case remove
    /// A connection held: reset the TerminalNoticeGate.
    case connectionConfirmed
}

/// The fixed copy of every notice. No ASCII digits, no placeholders, nothing from a profile.
/// Notices never say "VPN", "IP", "Cuven" or "Solomon" (SPEC5 §17 N5): the lock screen and
/// Notification Center history should not reveal VPN use, and iOS already shows the app's name.
enum StatusNoticeCopy {
    /// What the lock screen shows when previews are hidden.
    static let hiddenPreviewsPlaceholder = "状态有更新"

    static func reconnecting(afterConnect: Bool) -> StatusNotice {
        afterConnect
            ? notice(.reconnecting, "连接正在恢复", "连接中断，正在自动重新连接。恢复之前流量会被拦截，不会绕过加密连接发出。",
                     .active, sound: false, relevance: 0.6)
            : notice(.reconnecting, "正在连接", "暂时连不上服务器，正在继续尝试。连上之前流量会被拦截。",
                     .active, sound: false, relevance: 0.6)
    }

    static func blocking() -> StatusNotice {
        notice(.blocking, "断网保护正在拦截流量", "连接仍未恢复。为防止流量绕过加密连接，应用暂时无法联网，正在继续自动重试。",
               .active, sound: true, relevance: 1.0)
    }

    static func restored(afterConnect: Bool) -> StatusNotice {
        afterConnect
            ? notice(.restored, "连接已恢复", "流量重新经过加密连接传输。", .passive, sound: false, relevance: 0.1)
            : notice(.restored, "已连接", "流量现在经过加密连接传输。", .passive, sound: false, relevance: 0.1)
    }

    /// Another VPN or iOS Settings disabled or removed the configuration.
    static func replaced() -> StatusNotice {
        notice(.unexpectedStop, "保护已停止", "另一个配置或系统设置结束了连接，流量现在直接发出，不经过加密连接。",
               .urgent, sound: true, relevance: 0.9, repeatKey: "unexpectedStop.replaced", interval: 1800)
    }

    static func systemStop(alwaysOn: Bool) -> StatusNotice {
        alwaysOn
            ? notice(.unexpectedStop, "连接已被系统断开", "始终开启会让系统自动重新连接。长时间未恢复时，请打开应用查看。",
                     .passive, sound: false, relevance: 0.9, repeatKey: "unexpectedStop.system", interval: 1800)
            : notice(.unexpectedStop, "连接已被系统断开", "流量现在直接发出，不经过加密连接。打开应用可重新连接。",
                     .urgent, sound: true, relevance: 0.9, repeatKey: "unexpectedStop.system", interval: 1800)
    }

    static func alwaysOnPaused() -> StatusNotice {
        notice(.alwaysOnPaused, "始终开启已暂停", "连接在应用之外被断开，系统暂停了自动连接，流量现在直接发出。打开应用可恢复。",
               .urgent, sound: true, relevance: 0.95)
    }

    /// Level `.active` with 始终开启 (iOS keeps trying), `.urgent` without it.
    static func startFailed(_ category: StartFailureCategory, alwaysOn: Bool) -> StatusNotice {
        let title: String
        let body: String
        switch category {
        case .configuration:
            title = "未能开启保护"
            body = "配置无效或与安全设置不一致，请打开应用重新保存。"
        case .credential:
            title = "未能开启保护"
            body = "读不到连接密钥，请打开应用查看。"
        case .systemSettings:
            title = "未能开启保护"
            body = "系统未能应用网络设置，请打开应用重试。"
        case .unreachable:
            title = "未能连接"
            body = "暂时连不上服务器，保护没有开启，流量直接发出。"
        }
        return notice(.startFailed, title, body, alwaysOn ? .active : .urgent, sound: true, relevance: 0.85,
                      repeatKey: "startFailed.\(category.rawValue)", interval: 6 * 3600)
    }

    static func tcpFallback() -> StatusNotice {
        notice(.tcpFallback, "已改用备用通道", "当前网络限制了 UDP，已改用 TCP 备用通道。连接仍受保护，速度可能变慢。",
               .passive, sound: false, relevance: 0.2)
    }

    static func localNetwork() -> StatusNotice {
        notice(.localNetwork, "局域网流量可能绕过 VPN", "当前 Wi-Fi 把公网地址当作局域网。打开 Cuven，局域网流量也会经过 VPN。",
               .active, sound: false, relevance: 0.7, repeatKey: "localNetwork", interval: 3600)
    }

    /// Every variant, for tests and reviews.
    static var all: [StatusNotice] {
        [reconnecting(afterConnect: true), reconnecting(afterConnect: false), blocking(),
         restored(afterConnect: true), restored(afterConnect: false), replaced(),
         systemStop(alwaysOn: true), systemStop(alwaysOn: false), alwaysOnPaused(), tcpFallback(), localNetwork()]
            + StartFailureCategory.allCases.flatMap { [startFailed($0, alwaysOn: false), startFailed($0, alwaysOn: true)] }
    }

    private static func notice(
        _ kind: StatusNoticeKind, _ title: String, _ body: String, _ level: StatusNotice.Level,
        sound: Bool, relevance: Double, repeatKey: String? = nil, interval: TimeInterval = 0
    ) -> StatusNotice {
        StatusNotice(
            kind: kind, title: title, body: body, level: level, sound: sound, relevance: relevance,
            repeatKey: repeatKey, repeatInterval: interval
        )
    }
}

/// Decides what the single status notice shows. Events go in with a monotonic time in seconds
/// (the provider's `DispatchTime` uptime, which pauses while the device sleeps); actions come
/// out, plus the next time a `.tick` can change something. It has no timers, clocks or I/O.
///
/// - An outage is reported after 8 s (连接正在恢复) and 40 s (断网保护正在拦截流量), counted only while a
///   network is available. A connection that holds 3 s ends it: the notice becomes 已恢复 (quiet,
///   removed after 5 min) or is cleared.
/// - Alerting posts are at least 30 s apart and at most 4 per hour; past that, updates are posted
///   in place without sound or banner. The extension carries the alert times across processes
///   (`AlertBudgetStore`), so a restarted extension does not alert again at once.
/// - Stops and failed starts are reported only when traffic may now leave without the VPN or
///   needs the user, never for stops the app announced.
/// - TCP that replaced the expected carrier for 20 s after the connection was confirmed is
///   reported quietly (已改用备用通道), once per session unless QUIC held 10 min in between. The
///   extension reports TCP under 优先 TCP as the expected carrier (`TunnelCarrier(reported:preferTCP:)`).
struct StatusNoticeMachine {
    struct Timing: Sendable {
        var reconnectingAfter: TimeInterval = 8
        var blockingAfter: TimeInterval = 40
        var restoreConfirm: TimeInterval = 3
        var restoredLinger: TimeInterval = 300
        var minAlertInterval: TimeInterval = 30
        var alertBudget = 4
        var alertWindow: TimeInterval = 3600
        /// Longer than the core's TCP A/B (15 s), so a trial that returns to QUIC posts nothing.
        var carrierConfirm: TimeInterval = 20
        var carrierRearm: TimeInterval = 600
        var stopIntentValidity: TimeInterval = 20
        static let standard = Timing()
    }

    private enum Stage: Int, Comparable {
        case none, reconnecting, blocking
        static func < (lhs: Stage, rhs: Stage) -> Bool { lhs.rawValue < rhs.rawValue }
    }

    private(set) var preferences: NotificationPreferences
    private let timing: Timing

    // Session state, reset by `.started`.
    private(set) var isActive = false
    private var origin = StartOrigin.system
    private var alwaysOn = false
    private var sessionStart: TimeInterval = 0
    private var everConnected = false
    private var readySince: TimeInterval?
    private var confirmed = false
    private var outageStart: TimeInterval?
    private var outageAfterConnect = false
    private var stage = Stage.none
    private var networkAvailable = true
    private var deferredUntil: TimeInterval?
    private var tcpSince: TimeInterval?
    private var quicSince: TimeInterval?
    private var tcpNotified = false
    /// What is believed to be delivered. Unknown at the start of a session: an earlier process
    /// may have left a notice.
    private var slot: StatusNoticeKind?
    private var slotSince: TimeInterval = 0
    private var slotUnknown = true

    // Process state. The alert times can be restored from an earlier process.
    private var lastAlert: TimeInterval?
    private var alerts: [TimeInterval] = []
    private var stopIntentAt: TimeInterval?

    /// `alerts`: times of earlier alerting posts on this machine's clock, for example restored
    /// from `AlertBudgetStore` by a new extension process. They count towards the budget and the
    /// minimum interval as if this machine had posted them.
    init(
        preferences: NotificationPreferences = NotificationPreferences(), timing: Timing = .standard,
        alerts: [TimeInterval] = []
    ) {
        self.preferences = preferences
        self.timing = timing
        self.alerts = alerts.sorted()
        lastAlert = alerts.max()
    }

    /// The times of the alerting posts the budget counts, oldest first. The extension saves them
    /// whenever they change.
    var alertTimes: [TimeInterval] { alerts }

    mutating func handle(_ event: StatusEvent, at now: TimeInterval) -> [StatusAction] {
        switch event {
        case .started(let origin, let alwaysOn):
            startSession(origin: origin, alwaysOn: alwaysOn, at: now)
        case .connected:
            guard isActive else { return [] }
            readySince = now
            confirmed = false
        case .connectionLost:
            guard isActive else { return [] }
            connectionLost(at: now)
        case .failClosedStart:
            guard isActive else { return [] }
            outageStart = sessionStart
            outageAfterConnect = false
        case .network(let available):
            guard isActive else { return [] }
            if available && !networkAvailable && outageStart != nil {
                // Restart the debounce; stages already shown stay.
                outageStart = now
            }
            networkAvailable = available
        case .carrier(let carrier):
            guard isActive else { return [] }
            return carrierChanged(carrier, at: now) + evaluate(at: now)
        case .stopIntent:
            stopIntentAt = now
        case .stopped(let cause):
            return stopped(cause, at: now)
        case .startFailed(let category):
            return startFailed(category, at: now)
        case .preferences(let preferences):
            return apply(preferences) + evaluate(at: now)
        case .tick:
            break
        }
        return evaluate(at: now)
    }

    /// The earliest time a `.tick` can change something, or nil.
    var nextDeadline: TimeInterval? {
        guard isActive else { return nil }
        var deadlines: [TimeInterval] = []
        if let ready = readySince, !confirmed {
            deadlines.append(ready + timing.restoreConfirm)
        }
        if let start = outageStart, networkAvailable, !confirmed, readySince == nil {
            let threshold: TimeInterval?
            if stage < .reconnecting && preferences.allows(.reconnecting) {
                threshold = start + timing.reconnectingAfter
            } else if stage < .blocking && preferences.allows(.blocking) {
                threshold = start + timing.blockingAfter
            } else {
                threshold = nil
            }
            if var due = threshold {
                if let deferred = deferredUntil { due = max(due, deferred) }
                if let last = lastAlert, alertsWithinWindow(at: due) < timing.alertBudget {
                    due = max(due, last + timing.minAlertInterval)
                }
                deadlines.append(due)
            }
        }
        if slot == .restored {
            deadlines.append(slotSince + timing.restoredLinger)
        }
        if confirmed, let tcp = tcpSince, !tcpNotified, preferences.allows(.tcpFallback),
           slot == nil || slot == .restored {
            deadlines.append(tcp + timing.carrierConfirm)
        }
        if tcpNotified, let quic = quicSince {
            deadlines.append(quic + timing.carrierRearm)
        }
        return deadlines.min()
    }

    // MARK: Events

    private mutating func startSession(origin: StartOrigin, alwaysOn: Bool, at now: TimeInterval) {
        isActive = true
        self.origin = origin
        self.alwaysOn = alwaysOn
        sessionStart = now
        everConnected = false
        readySince = nil
        confirmed = false
        outageStart = nil
        outageAfterConnect = false
        stage = .none
        networkAvailable = true
        deferredUntil = nil
        tcpSince = nil
        quicSince = nil
        tcpNotified = false
        slot = nil
        slotSince = now
        slotUnknown = true
    }

    private mutating func connectionLost(at now: TimeInterval) {
        if confirmed {
            // A new outage after a connection that held.
            confirmed = false
            outageStart = now
            outageAfterConnect = true
            stage = .none
            deferredUntil = nil
        } else if outageStart == nil {
            outageStart = now
            outageAfterConnect = everConnected
        }
        // A connection that drops within the confirmation window continues the same outage.
        readySince = nil
        tcpSince = nil
        quicSince = nil
    }

    private mutating func carrierChanged(_ carrier: TunnelCarrier, at now: TimeInterval) -> [StatusAction] {
        switch carrier {
        case .tcp:
            quicSince = nil
            if tcpSince == nil { tcpSince = now }
            return []
        case .quic:
            tcpSince = nil
            if quicSince == nil { quicSince = now }
            guard slot == .tcpFallback else { return [] }
            slot = nil
            return [.remove]
        }
    }

    private mutating func stopped(_ cause: StopCause, at now: TimeInterval) -> [StatusAction] {
        guard isActive else { return [] }
        isActive = false
        let intended = stopIntentAt.map { now >= $0 && now - $0 <= timing.stopIntentValidity } ?? false
        // The app announced this stop, or there is nothing to report: stale notices go.
        if intended || cause == .silent {
            return clear()
        }
        let notice: StatusNotice
        switch cause {
        case .silent:
            return clear()
        case .user:
            // Without 始终开启 the user simply turned the VPN off.
            guard alwaysOn else { return clear() }
            notice = StatusNoticeCopy.alwaysOnPaused()
        case .replaced:
            notice = StatusNoticeCopy.replaced()
        case .system:
            notice = StatusNoticeCopy.systemStop(alwaysOn: alwaysOn)
        }
        // These bypass the alert interval and budget: they are rare and limited across processes.
        guard preferences.allows(notice.kind) else { return clear() }
        return post(notice, at: now)
    }

    private mutating func startFailed(_ category: StartFailureCategory?, at now: TimeInterval) -> [StatusAction] {
        guard isActive else { return [] }
        isActive = false
        // Starts the app made itself show their error in the app. With 始终开启 a network failure
        // keeps the tunnel up fail-closed instead of ending the start.
        guard let category, origin == .system, !(alwaysOn && category == .unreachable),
              preferences.allows(.startFailed) else { return [] }
        return post(StatusNoticeCopy.startFailed(category, alwaysOn: alwaysOn), at: now)
    }

    private mutating func apply(_ new: NotificationPreferences) -> [StatusAction] {
        let old = preferences
        preferences = new
        if !new.enabled {
            deferredUntil = nil
            if slot != nil || old.enabled || (slotUnknown && new.revision > 0) {
                slot = nil
                slotUnknown = false
                return [.remove]
            }
            return []
        }
        if let shown = slot, !new.allows(shown) {
            slot = nil
            return [.remove]
        }
        return []
    }

    // MARK: Evaluation

    private mutating func evaluate(at now: TimeInterval) -> [StatusAction] {
        guard isActive else { return [] }
        var actions: [StatusAction] = []

        // 1. A connection held long enough: the outage is over.
        if let ready = readySince, !confirmed, now >= ready + timing.restoreConfirm {
            confirmed = true
            if slot == .reconnecting || slot == .blocking {
                if preferences.allows(.restored) {
                    actions += post(StatusNoticeCopy.restored(afterConnect: outageAfterConnect), at: now)
                } else {
                    slot = nil
                    actions.append(.remove)
                }
            } else if slotUnknown {
                // An earlier process may have left a notice; removing nothing is harmless. A user
                // who never set up notifications has nothing to remove.
                slot = nil
                if preferences.enabled || preferences.revision > 0 {
                    actions.append(.remove)
                }
            }
            slotUnknown = false
            everConnected = true
            outageStart = nil
            stage = .none
            deferredUntil = nil
            actions.append(.connectionConfirmed)
        }

        // 2. Escalate an outage while a network is available and no connection is up.
        if let start = outageStart, networkAvailable, !confirmed, readySince == nil {
            let elapsed = now - start
            let target: Stage
            if elapsed >= timing.blockingAfter && preferences.allows(.blocking) {
                target = .blocking
            } else if elapsed >= timing.reconnectingAfter && preferences.allows(.reconnecting) {
                target = .reconnecting
            } else {
                target = .none
            }
            if target > stage {
                alerts.removeAll { now - $0 >= timing.alertWindow }
                let budgetLeft = alerts.count < timing.alertBudget
                if budgetLeft, let last = lastAlert, now < last + timing.minAlertInterval {
                    deferredUntil = last + timing.minAlertInterval
                } else {
                    var notice = target == .blocking
                        ? StatusNoticeCopy.blocking()
                        : StatusNoticeCopy.reconnecting(afterConnect: outageAfterConnect)
                    if budgetLeft {
                        lastAlert = now
                        alerts.append(now)
                    } else {
                        notice = notice.silenced
                    }
                    actions += post(notice, at: now)
                    stage = target
                    deferredUntil = nil
                }
            }
        }

        // 3. 已恢复 stays a few minutes, then goes.
        if slot == .restored, now >= slotSince + timing.restoredLinger {
            slot = nil
            actions.append(.remove)
        }

        // 4. TCP fallback carrier, once per session unless QUIC held for a while in between.
        if tcpNotified, let quic = quicSince, now - quic >= timing.carrierRearm {
            tcpNotified = false
        }
        if confirmed, let tcp = tcpSince, !tcpNotified, now >= tcp + timing.carrierConfirm,
           preferences.allows(.tcpFallback), slot == nil || slot == .restored {
            actions += post(StatusNoticeCopy.tcpFallback(), at: now)
            tcpNotified = true
        }
        return actions
    }

    private mutating func post(_ notice: StatusNotice, at now: TimeInterval) -> [StatusAction] {
        slot = notice.kind
        slotSince = now
        slotUnknown = false
        return [.post(notice)]
    }

    /// Removes whatever may be shown.
    private mutating func clear() -> [StatusAction] {
        let mayShow = slot != nil || (slotUnknown && (preferences.enabled || preferences.revision > 0))
        slot = nil
        slotUnknown = false
        return mayShow ? [.remove] : []
    }

    private func alertsWithinWindow(at time: TimeInterval) -> Int {
        alerts.filter { time - $0 < timing.alertWindow }.count
    }
}
