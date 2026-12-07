import Foundation

// 追踪器拦截 and 隐私报告 (DESIGN13 §3.6 C6, ROADMAP16 W3), the parts both targets share: the user's
// settings and how they reach the extension, the control message, the report the extension
// returns, and the recent-blocks ring (owner decision D-12). Foundation only, so the Linux XCTests
// run it.
//
// Privacy: the report holds fixed codes, counts and catalogue service ids only, never a domain, an
// address or a time of day. Service names come from the tracker list in the app, never over the
// 统计中转. The ring travels only by provider message, never through the keychain mailbox.
//
// The JSON follows shield's handoff (docs/roadmap/handoff/shield.md on claude/r16-shield): the
// extension calls `Shield.statsJSON`, `recentJSON` and `control`; the switch itself is a VPN setting
// (`VPNProfile.trackerBlocking`, saved through the floating bar).

extension TunnelConfiguration {
    /// providerConfiguration key: JSON `TrackerSettings` (remembered 放行). Not part of `VPNProfile`,
    /// so a change never makes the draft dirty and never restarts the tunnel.
    static let trackersKey = "Trackers"
    /// Provider message prefix of the privacy control and report.
    static let privacyMessage = "cuven.privacy.v1"
}

/// The user's remembered 放行 (the switch is `VPNProfile.trackerBlocking`).
///
/// Each entry keeps the service's name with its id. A tracker-core update may give an id to another
/// service (the core keeps ids append-only only against the built-in catalogue), so the app sends
/// the pairs (`PrivacyControl.allowed`) and the shield lets a service through only when the
/// catalogue it judges with names it the same (shield track). `reconciled(names:)` keeps the app's
/// own list in step for 隐私报告; it is not what enforces the pinning. Once the extension wiring
/// lands, a remembered 放行 whose id names another service will drop there. An entry without a name
/// (no build wrote bare ids) is dropped: the user taps 放行 again.
struct TrackerSettings: Codable, Equatable, Sendable {
    static let maxAllowed = 256
    /// The longest name kept, in UTF-8 bytes (catalogue names are short).
    static let maxNameBytes = 64
    /// Room for `maxAllowed` pairs even when every name needs JSON escapes (about 40 KB), below
    /// shield's 128 KiB control cap.
    static let maxEncodedBytes = 64 << 10

    /// One remembered service: its catalogue id and the name it had when the user let it through.
    struct Allowed: Codable, Equatable, Hashable, Sendable {
        var id: Int
        var name: String
    }

    /// Higher wins at the extension; the app bumps it on every change.
    var revision: Int64
    /// Services the user lets through, remembered across connections. 高安全模式 ignores them.
    var allowed: [Allowed]

    init(revision: Int64 = 0, allowed: [Allowed] = []) {
        self.revision = revision
        self.allowed = Self.normalized(allowed)
    }

    /// The remembered ids, for the 隐私报告 list.
    var allowedIDs: [Int] { allowed.map(\.id) }

    /// Positive ids with a name, one entry per id (the first), names cut to `maxNameBytes`, sorted by
    /// id, at most `maxAllowed`.
    static func normalized(_ entries: [Allowed]) -> [Allowed] {
        var seen = Set<Int>()
        let kept = entries.compactMap { entry -> Allowed? in
            let name = clipped(entry.name)
            guard entry.id > 0, !name.isEmpty, seen.insert(entry.id).inserted else { return nil }
            return Allowed(id: entry.id, name: name)
        }
        return Array(kept.sorted { $0.id < $1.id }.prefix(maxAllowed))
    }

    static func normalized(_ ids: [Int]) -> [Int] {
        Array(Set(ids.filter { $0 > 0 }).sorted().prefix(maxAllowed))
    }

    private static func clipped(_ name: String) -> String {
        var result = ""
        for character in name {
            guard result.utf8.count + String(character).utf8.count <= maxNameBytes else { break }
            result.append(character)
        }
        return result
    }

    /// The app's list after its catalogue changed: `names` gives a service's name in the app's
    /// catalogue, nil for an id it does not have. An entry stays only if its id still names the same
    /// service. The revision goes up when anything changed. For the 隐私报告 list only: the shield
    /// checks the pairs against its own catalogue.
    func reconciled(names: (Int) -> String?) -> TrackerSettings {
        let kept = allowed.filter { entry in names(entry.id).map(Self.clipped) == entry.name }
        guard kept != allowed else { return self }
        return TrackerSettings(revision: revision + 1, allowed: kept)
    }

    var encoded: Data? {
        guard let data = try? JSONEncoder().encode(self), data.count <= Self.maxEncodedBytes else { return nil }
        return data
    }

    static func decode(_ data: Data) -> TrackerSettings? {
        guard data.count <= maxEncodedBytes, let settings = try? JSONDecoder().decode(Self.self, from: data) else {
            return nil
        }
        return TrackerSettings(revision: settings.revision, allowed: settings.allowed)
    }
}

/// The app's copy of the remembered 放行 (UserDefaults `TrackerSettings`, app only): the saved
/// configuration's copy is written only while the tunnel is down, like 例外网络's settings.
struct TrackerSettingsStore {
    static let storageKey = "TrackerSettings"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    func load() -> TrackerSettings? {
        defaults.data(forKey: Self.storageKey).flatMap(TrackerSettings.decode)
    }

    func save(_ settings: TrackerSettings) {
        defaults.set(settings.encoded, forKey: Self.storageKey)
    }

    func remove() {
        defaults.removeObject(forKey: Self.storageKey)
    }
}

/// The settings a save of the VPN configuration carries next to the profiles: they are not part of
/// a profile, so they never make a save necessary, and only those the user has set are written.
/// `VPNController.writeConfiguration` merges these values; a save must never drop one.
enum ConfigurationCarry {
    static func values(notifications: NotificationPreferences, exemptions: ExemptionSettings,
                       trackers: TrackerSettings) -> [String: Data] {
        var values: [String: Data] = [:]
        if notifications.revision > 0 { values[TunnelConfiguration.notificationsKey] = notifications.encoded() }
        if exemptions.revision > 0 { values[TunnelConfiguration.exemptionsKey] = exemptions.encoded() }
        if trackers.revision > 0, let encoded = trackers.encoded { values[TunnelConfiguration.trackersKey] = encoded }
        return values
    }
}

/// What the app asks of the running extension (`Shield.control`).
struct PrivacyControl: Codable, Equatable, Sendable {
    /// The longest pause the extension accepts, on its own clock.
    static let maxPauseSeconds = 600

    /// The settings revision; the higher one wins and the report echoes it.
    var rev: Int64
    /// Seconds to pause blocking (≤ 600); 0 resumes. 高安全模式 ignores it.
    var pause: Int
    /// Remembered services to let through, with the name each had when the user let it through; the
    /// shield lets one through only while its catalogue names that id the same.
    var allowed: [TrackerSettings.Allowed]
    /// Services let through for this connection only.
    var session: [Int]
    /// Reset the counters and the ring.
    var clear: Bool
    /// Let the experimental blocks (仿冒域名, 未列名追踪) through for this connection, also in 高安全模式.
    var allowExperimental: Bool

    /// - Parameter rev: the control's revision when it is not the settings' own (a pause or a
    ///   change of this connection's 放行 needs one above every revision the shield has seen).
    init(settings: TrackerSettings, rev: Int64? = nil, pause: Int = 0, session: [Int] = [], clear: Bool = false,
         allowExperimental: Bool = false) {
        self.rev = rev ?? settings.revision
        self.pause = min(max(0, pause), Self.maxPauseSeconds)
        allowed = settings.allowed
        self.session = TrackerSettings.normalized(session)
        self.clear = clear
        self.allowExperimental = allowExperimental
    }

    /// The JSON `Shield.control` takes.
    var json: String? {
        (try? JSONEncoder().encode(self)).map { String(decoding: $0, as: UTF8.self) }
    }

    /// `cuven.privacy.v1` followed by the JSON.
    var message: Data? {
        guard let json = try? JSONEncoder().encode(self) else { return nil }
        return Data((TunnelConfiguration.privacyMessage + " ").utf8) + json
    }
}

/// `Shield.statsJSON`: the report in the stats snapshot's `privacy` field. Counts are per
/// connection, in the extension's memory only; services are catalogue ids, never names.
struct PrivacyReport: Codable, Equatable, Sendable {
    enum State: String, Codable, Sendable {
        case on, paused, fault
    }

    /// One gate's counts: tls, quic, http, dns, cname.
    struct Gate: Codable, Equatable, Sendable {
        var checked: Int64 = 0
        var blocked: Int64 = 0
        var allowed: Int64 = 0
        var unchecked: Int64 = 0
        /// Listed but not Lab-verified: counted, never blocked.
        var observed: Int64 = 0

        init(checked: Int64 = 0, blocked: Int64 = 0, allowed: Int64 = 0, unchecked: Int64 = 0, observed: Int64 = 0) {
            self.checked = checked
            self.blocked = blocked
            self.allowed = allowed
            self.unchecked = unchecked
            self.observed = observed
        }

        init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            func n(_ key: CodingKeys) throws -> Int64 { PrivacyReport.clamp(try c.decodeIfPresent(Int64.self, forKey: key) ?? 0) }
            self.init(checked: try n(.checked), blocked: try n(.blocked), allowed: try n(.allowed),
                      unchecked: try n(.unchecked), observed: try n(.observed))
        }

        private enum CodingKeys: String, CodingKey { case checked, blocked, allowed, unchecked, observed }

        func encode(to encoder: any Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(checked, forKey: .checked)
            try c.encode(blocked, forKey: .blocked)
            try c.encode(allowed, forKey: .allowed)
            try c.encode(unchecked, forKey: .unchecked)
            try c.encode(observed, forKey: .observed)
        }
    }

    /// One `byService` pair: catalogue id and blocks.
    struct Service: Equatable, Sendable {
        var id: Int
        var blocked: Int64
    }

    var v: Int
    var state: State
    /// 高安全模式: no pause, remembered 放行 ignored.
    var strict: Bool
    /// The tracker list version in use.
    var version: Int
    var gates: [String: Gate]
    /// Blocks per category: ads, analytics, attribution, fingerprint, cloaked; later lookalike, suspect.
    var categories: [String: Int64]
    var byService: [Service]
    var uncheckedECH: Int64
    var ownDNS: Int64
    var pauseSeconds: Int
    /// The highest settings revision the extension applied.
    var revision: Int64

    static let maxEncodedBytes = 32 << 10
    /// The largest count kept (2^53): sums of clamped counts saturate there instead of overflowing.
    static let maxCount: Int64 = 1 << 53

    static func clamp(_ value: Int64) -> Int64 { min(max(0, value), maxCount) }

    /// The sum of counts, saturating at `maxCount`.
    static func sum<S: Sequence>(_ values: S) -> Int64 where S.Element == Int64 {
        values.reduce(0) { min($0 + clamp($1), maxCount) }
    }

    var blocked: Int64 { Self.sum(gates.values.map(\.blocked)) }
    var unchecked: Int64 { Self.sum(gates.values.map(\.unchecked)) }
    var observed: Int64 { Self.sum(gates.values.map(\.observed)) }

    private enum CodingKeys: String, CodingKey {
        case v, state, strict, version, gates, categories, byService, uncheckedECH, ownDNS, pauseSeconds, revision
    }

    /// An empty report in `state` (version 1, no counts).
    init(state: State) {
        v = 1
        self.state = state
        strict = false
        version = 0
        gates = [:]
        categories = [:]
        byService = []
        uncheckedECH = 0
        ownDNS = 0
        pauseSeconds = 0
        revision = 0
    }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        state = try c.decode(State.self, forKey: .state)
        strict = try c.decodeIfPresent(Bool.self, forKey: .strict) ?? false
        version = try c.decodeIfPresent(Int.self, forKey: .version) ?? 0
        gates = try c.decodeIfPresent([String: Gate].self, forKey: .gates) ?? [:]
        categories = (try c.decodeIfPresent([String: Int64].self, forKey: .categories) ?? [:]).mapValues(Self.clamp)
        // [[id, blocks]]; pairs that are not two non-negative numbers with a catalogue id are dropped.
        let pairs = try c.decodeIfPresent([[Int64]].self, forKey: .byService) ?? []
        byService = pairs.compactMap { pair in
            guard pair.count == 2, pair[0] > 0, pair[0] <= Int64(Int32.max), pair[1] >= 0 else { return nil }
            return Service(id: Int(pair[0]), blocked: Self.clamp(pair[1]))
        }
        uncheckedECH = Self.clamp(try c.decodeIfPresent(Int64.self, forKey: .uncheckedECH) ?? 0)
        ownDNS = Self.clamp(try c.decodeIfPresent(Int64.self, forKey: .ownDNS) ?? 0)
        pauseSeconds = min(max(0, try c.decodeIfPresent(Int.self, forKey: .pauseSeconds) ?? 0),
                           PrivacyControl.maxPauseSeconds)
        revision = try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 0
    }

    /// The shield's own JSON shape, so the report reaches the app in `cuven.stats.v1` exactly as
    /// `Shield.statsJSON` wrote it (after the clamps).
    func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(v, forKey: .v)
        try c.encode(state, forKey: .state)
        try c.encode(strict, forKey: .strict)
        try c.encode(version, forKey: .version)
        try c.encode(gates, forKey: .gates)
        try c.encode(categories, forKey: .categories)
        try c.encode(byService.map { [Int64($0.id), $0.blocked] }, forKey: .byService)
        try c.encode(uncheckedECH, forKey: .uncheckedECH)
        try c.encode(ownDNS, forKey: .ownDNS)
        try c.encode(pauseSeconds, forKey: .pauseSeconds)
        try c.encode(revision, forKey: .revision)
    }

    static func decode(_ data: Data) -> PrivacyReport? {
        guard data.count <= maxEncodedBytes, let report = try? JSONDecoder().decode(Self.self, from: data),
              report.v == 1 else { return nil }
        return report
    }

    /// The report of a session whose shield could not start although 追踪器拦截 is on: nothing is
    /// blocked, which the card shows as a fault.
    static let unavailable = PrivacyReport(state: .fault)
}

/// How the extension starts the session's shield (`MobileNewShield`, handoff/shield.md §1).
enum ShieldStart {
    static let maxSessionHosts = 64
    /// The speed test's host (SpeedTestPlan.host), which the extension cannot read from the app.
    static let speedTestHost = "speed.cloudflare.com"

    /// "strict" in 高安全模式 (no pause, remembered 放行 ignored), "smart" in 智能模式, else "standard".
    static func mode(highSecurity: Bool, smartMode: Bool) -> String {
        highSecurity ? "strict" : smartMode ? "smart" : "standard"
    }

    /// This session's own hosts, never blocked even if a catalogue listed them: the servers (address
    /// and TLS name), the DoH resolver, the module source and the speed test. Lowercased, without
    /// repeats or IP literals' brackets, at most `maxSessionHosts`.
    static func sessionHosts(_ hosts: [String?]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for host in hosts {
            guard var name = host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !name.isEmpty else {
                continue
            }
            if name.hasPrefix("["), name.hasSuffix("]") { name = String(name.dropFirst().dropLast()) }
            if name.hasSuffix(".") { name.removeLast() }
            guard !name.isEmpty, name.utf8.count <= 253, seen.insert(name).inserted else { continue }
            result.append(name)
            if result.count == maxSessionHosts { break }
        }
        return result
    }

    /// `NewShield`'s JSON: the in-place DNS answers and the CNAME checks only in 标准, where the
    /// in-place layer serves (handoff/shield.md §1).
    static func configJSON(highSecurity: Bool, smartMode: Bool, sessionHosts: [String]) -> String {
        let mode = mode(highSecurity: highSecurity, smartMode: smartMode)
        let config: [String: Any] = [
            "mode": mode,
            "dnsInPlace": mode == "standard",
            "cname": mode == "standard",
            "sessionHosts": Array(sessionHosts.prefix(maxSessionHosts)),
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }
}

/// A service of the catalogue the shield judges with (`Shield.servicesJSON`): the names the
/// report's ids stand for, and the name a remembered 放行 is pinned to.
struct TrackerService: Codable, Equatable, Sendable {
    var id: Int
    var name: String
    var category: String
    /// Lab-verified: blocks. Otherwise only counted.
    var verified: Bool
}

/// The `cuven.privacy.v1` exchange: the app sends `PrivacyControl.message`; the extension applies
/// the control to the session's shield and answers whether it did, the recent-blocks ring and the
/// catalogue's services. Provider message only, never the 统计中转.
struct PrivacyReply: Codable, Equatable, Sendable {
    static let maxRequestBytes = 128 << 10
    /// Room for a catalogue of a few thousand services.
    static let maxEncodedBytes = 512 << 10

    var applied: Bool
    var recent: [PrivacyRecentBlock]
    var services: [TrackerService]
    /// The highest control revision the shield has applied (its report's `revision`), so a
    /// relaunched app sends above it; 0 from an older extension.
    var revision: Int64 = 0
    /// Seconds left of a pause (its report's `pauseSeconds`), so a control that is not a pause
    /// keeps it.
    var pauseSeconds: Int = 0

    init(applied: Bool, recent: [PrivacyRecentBlock], services: [TrackerService], revision: Int64 = 0,
         pauseSeconds: Int = 0) {
        self.applied = applied
        self.recent = recent
        self.services = services
        self.revision = revision
        self.pauseSeconds = pauseSeconds
    }

    private enum CodingKeys: String, CodingKey { case applied, recent, services, revision, pauseSeconds }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        applied = try c.decode(Bool.self, forKey: .applied)
        recent = try c.decode([PrivacyRecentBlock].self, forKey: .recent)
        services = try c.decode([TrackerService].self, forKey: .services)
        revision = max(0, try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 0)
        pauseSeconds = min(max(0, try c.decodeIfPresent(Int.self, forKey: .pauseSeconds) ?? 0),
                           PrivacyControl.maxPauseSeconds)
    }

    /// The control JSON of a request, or nil when `data` is not one.
    static func controlJSON(_ data: Data) -> String? {
        let prefix = Data((TunnelConfiguration.privacyMessage + " ").utf8)
        guard data.count <= prefix.count + maxRequestBytes, data.starts(with: prefix) else { return nil }
        return String(data: data.dropFirst(prefix.count), encoding: .utf8)
    }

    /// The reply from the shield's own JSON (`recentJSON`, `servicesJSON`); malformed parts read
    /// as empty.
    static func compose(applied: Bool, recentJSON: String, servicesJSON: String, statsJSON: String = "") -> Data {
        let recent = PrivacyRecentBlock.decode(Data(recentJSON.utf8)) ?? []
        let services = (try? JSONDecoder().decode([TrackerService].self, from: Data(servicesJSON.utf8))) ?? []
        let report = PrivacyReport.decode(Data(statsJSON.utf8))
        let reply = PrivacyReply(applied: applied, recent: recent, services: services,
                                 revision: report?.revision ?? 0,
                                 pauseSeconds: report?.state == .paused ? report?.pauseSeconds ?? 0 : 0)
        return (try? JSONEncoder().encode(reply)) ?? Data(#"{"applied":false,"recent":[],"services":[]}"#.utf8)
    }

    static func decode(_ data: Data?) -> PrivacyReply? {
        guard let data, data.count <= maxEncodedBytes else { return nil }
        return try? JSONDecoder().decode(Self.self, from: data)
    }
}

/// One entry of `Shield.recentJSON`, the recent-blocks ring (D-12): at most 32, the last 10
/// minutes, newest first, provider message only.
struct PrivacyRecentBlock: Codable, Equatable, Sendable {
    static let maxEntries = 32
    static let maxEncodedBytes = 4 << 10
    /// The ring keeps 10 minutes.
    static let maxAgeSeconds = 600

    /// The ring as `recentJSON` returns it: nil above 4 KiB or when malformed; at most
    /// `maxEntries`, ages clamped to 0…600 s, entries without a catalogue id dropped.
    static func decode(_ data: Data) -> [PrivacyRecentBlock]? {
        guard data.count <= maxEncodedBytes,
              let entries = try? JSONDecoder().decode([PrivacyRecentBlock].self, from: data) else { return nil }
        return entries.prefix(maxEntries).compactMap { entry in
            guard entry.service >= 1, entry.service <= Int(Int32.max) else { return nil }
            var entry = entry
            entry.agoSeconds = min(max(0, entry.agoSeconds), maxAgeSeconds)
            return entry
        }
    }

    var service: Int
    var gate: String
    var category: String
    /// Seconds since the block, on the extension's clock (never a time of day).
    var agoSeconds: Int
}
