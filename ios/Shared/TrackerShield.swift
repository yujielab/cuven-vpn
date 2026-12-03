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
/// service (the core keeps ids append-only only against the built-in catalogue), so whenever the
/// catalogue changes `reconciled(names:)` drops every entry whose id is gone or now names another
/// service: that service blocks again (fail closed). Settings saved as bare ids are migrated there by
/// recording the current name; until then a nameless entry lets nothing through.
struct TrackerSettings: Codable, Equatable, Sendable {
    static let maxAllowed = 256
    /// The longest name kept, in UTF-8 bytes (catalogue names are short).
    static let maxNameBytes = 64
    static let maxEncodedBytes = 32 << 10

    /// One remembered service: its catalogue id and the name it had when the user let it through.
    struct Allowed: Codable, Equatable, Hashable, Sendable {
        var id: Int
        /// "" for an entry migrated from a bare id and not yet reconciled.
        var name: String

        init(id: Int, name: String) {
            self.id = id
            self.name = name
        }

        /// A bare id (settings saved before names were kept) or `{"id":…,"name":…}`.
        init(from decoder: Decoder) throws {
            if let id = try? decoder.singleValueContainer().decode(Int.self) {
                self.init(id: id, name: "")
                return
            }
            let container = try decoder.container(keyedBy: CodingKeys.self)
            self.init(id: try container.decode(Int.self, forKey: .id), name: try container.decode(String.self, forKey: .name))
        }

        private enum CodingKeys: String, CodingKey { case id, name }
    }

    /// Higher wins at the extension; the app bumps it on every change.
    var revision: Int64
    /// Services the user lets through, remembered across connections. 高安全模式 ignores them.
    var allowed: [Allowed]

    init(revision: Int64 = 0, allowed: [Allowed] = []) {
        self.revision = revision
        self.allowed = Self.normalized(allowed)
    }

    /// The ids that let a service through: only entries that carry a name.
    var allowedIDs: [Int] { allowed.filter { !$0.name.isEmpty }.map(\.id) }

    /// Positive ids, one entry per id (the first), names cut to `maxNameBytes`, sorted by id, at
    /// most `maxAllowed`.
    static func normalized(_ entries: [Allowed]) -> [Allowed] {
        var seen = Set<Int>()
        let kept = entries.compactMap { entry -> Allowed? in
            guard entry.id > 0, seen.insert(entry.id).inserted else { return nil }
            return Allowed(id: entry.id, name: clipped(entry.name))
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

    /// The settings after the catalogue changed (or was first read): `names` gives a service's name
    /// in the catalogue in use, nil for an id it does not have. An entry stays only if its id still
    /// names the same service; a migrated entry takes the current name. The revision goes up when
    /// anything changed, so the extension takes the new list.
    func reconciled(names: (Int) -> String?) -> TrackerSettings {
        let kept = allowed.compactMap { entry -> Allowed? in
            guard let current = names(entry.id).map(Self.clipped), !current.isEmpty else { return nil }
            if entry.name.isEmpty { return Allowed(id: entry.id, name: current) }
            return entry.name == current ? entry : nil
        }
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

/// What the app asks of the running extension (`Shield.control`).
struct PrivacyControl: Codable, Equatable, Sendable {
    /// The longest pause the extension accepts, on its own clock.
    static let maxPauseSeconds = 600

    /// The settings revision; the higher one wins and the report echoes it.
    var rev: Int64
    /// Seconds to pause blocking (≤ 600); 0 resumes. 高安全模式 ignores it.
    var pause: Int
    /// Remembered services to let through.
    var allowed: [Int]
    /// Services let through for this connection only.
    var session: [Int]
    /// Reset the counters and the ring.
    var clear: Bool
    /// Let the experimental blocks (仿冒域名, 未列名追踪) through for this connection, also in 高安全模式.
    var allowExperimental: Bool

    init(settings: TrackerSettings, pause: Int = 0, session: [Int] = [], clear: Bool = false,
         allowExperimental: Bool = false) {
        rev = settings.revision
        self.pause = min(max(0, pause), Self.maxPauseSeconds)
        allowed = settings.allowedIDs
        self.session = TrackerSettings.normalized(session)
        self.clear = clear
        self.allowExperimental = allowExperimental
    }

    /// `cuven.privacy.v1` followed by the JSON.
    var message: Data? {
        guard let json = try? JSONEncoder().encode(self) else { return nil }
        return Data((TunnelConfiguration.privacyMessage + " ").utf8) + json
    }
}

/// `Shield.statsJSON`: the report in the stats snapshot's `privacy` field. Counts are per
/// connection, in the extension's memory only; services are catalogue ids, never names.
struct PrivacyReport: Decodable, Equatable, Sendable {
    enum State: String, Decodable, Sendable {
        case on, paused, fault
    }

    /// One gate's counts: tls, quic, http, dns, cname.
    struct Gate: Decodable, Equatable, Sendable {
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

    static func decode(_ data: Data) -> PrivacyReport? {
        guard data.count <= maxEncodedBytes, let report = try? JSONDecoder().decode(Self.self, from: data),
              report.v == 1 else { return nil }
        return report
    }
}

/// One entry of `Shield.recentJSON`, the recent-blocks ring (D-12): at most 32, the last 10
/// minutes, newest first, provider message only.
struct PrivacyRecentBlock: Decodable, Equatable, Sendable {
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
