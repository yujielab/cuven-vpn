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
// The core's REPORT API (shield track, core/shield/{report,control}.go) is not merged yet: these
// types are the app track's stub of its JSON, to be aligned with shield's handoff.

extension TunnelConfiguration {
    /// providerConfiguration key: JSON `TrackerSettings`. Not part of `VPNProfile`, so a change
    /// never makes the draft dirty and never restarts the tunnel.
    static let trackersKey = "Trackers"
    /// Provider message prefix of the privacy control and report.
    static let privacyMessage = "cuven.privacy.v1"
}

/// The user's 追踪器拦截 settings.
struct TrackerSettings: Codable, Equatable, Sendable {
    static let maxAllowed = 256
    static let maxEncodedBytes = 4096

    /// Higher wins at the extension; the app bumps it on every change.
    var revision: Int64
    /// 追踪器拦截 is on.
    var enabled: Bool
    /// Services the user lets through (catalogue ids), remembered across connections. 高安全模式
    /// ignores them.
    var allowed: [Int]

    init(revision: Int64 = 0, enabled: Bool = false, allowed: [Int] = []) {
        self.revision = revision
        self.enabled = enabled
        self.allowed = Self.normalized(allowed)
    }

    static func normalized(_ ids: [Int]) -> [Int] {
        Array(Set(ids.filter { $0 > 0 }).sorted().prefix(maxAllowed))
    }

    var encoded: Data? {
        guard let data = try? JSONEncoder().encode(self), data.count <= Self.maxEncodedBytes else { return nil }
        return data
    }

    static func decode(_ data: Data) -> TrackerSettings? {
        guard data.count <= maxEncodedBytes, let settings = try? JSONDecoder().decode(Self.self, from: data) else {
            return nil
        }
        return TrackerSettings(revision: settings.revision, enabled: settings.enabled, allowed: settings.allowed)
    }
}

/// What the app asks of the running extension.
struct PrivacyControl: Codable, Equatable, Sendable {
    /// The longest pause the extension accepts, on its own clock.
    static let maxPauseSeconds = 600

    var v = 1
    /// The settings revision this control carries; the extension echoes the highest it applied.
    var rev: Int64
    var enabled: Bool
    /// Seconds to pause blocking (≤ 600); 0 resumes. 高安全模式 ignores it.
    var pause: Int
    /// Remembered services to let through.
    var allowed: [Int]
    /// Services let through for this connection only.
    var session: [Int]
    /// Reset the counters and the ring.
    var clear: Bool

    init(settings: TrackerSettings, pause: Int = 0, session: [Int] = [], clear: Bool = false) {
        rev = settings.revision
        enabled = settings.enabled
        self.pause = min(max(0, pause), Self.maxPauseSeconds)
        allowed = settings.allowed
        self.session = TrackerSettings.normalized(session)
        self.clear = clear
    }

    /// `cuven.privacy.v1` followed by the JSON.
    var message: Data? {
        guard let json = try? JSONEncoder().encode(self) else { return nil }
        return Data((TunnelConfiguration.privacyMessage + " ").utf8) + json
    }
}

/// The report the extension returns (in the stats snapshot's `privacy` field, and as the reply to a
/// control message). Counts are per connection, in the extension's memory only.
struct PrivacyReport: Codable, Equatable, Sendable {
    enum State: String, Codable, Sendable {
        /// Blocking runs.
        case on
        /// The switch is off.
        case off
        /// Paused by the user; `pausedFor` seconds left.
        case paused
        /// The shield failed; traffic passes as without it.
        case fault
    }

    struct Category: Codable, Equatable, Sendable {
        /// "ads", "analytics", "attribution", "fingerprinting"; others show as 其他.
        var id: String
        var blocked: Int64
    }

    struct Service: Codable, Equatable, Sendable {
        /// Catalogue id; the app looks the name up in its tracker list.
        var id: Int
        var category: String
        var blocked: Int64
    }

    /// checked ÷ (checked + unchecked) per layer, 0…1.
    struct Coverage: Codable, Equatable, Sendable {
        var dns: Double?
        var tls: Double?
        var quic: Double?
    }

    var v: Int
    var state: State
    /// The highest settings revision the extension applied.
    var rev: Int64
    var pausedFor: Int?
    /// 「内置 v1」 or the active tracker-core version.
    var list: String?
    var blocked: Int64
    var checked: Int64
    var unchecked: Int64
    var categories: [Category]
    var services: [Service]
    var coverage: Coverage?
    /// Connections to apps' own encrypted DNS seen.
    var ownDNS: Int64?
    /// How system DNS is resolved: core-doh, core-plain, os-doh or plain.
    var dnsPath: String?

    static let maxEncodedBytes = 16 << 10

    static func decode(_ data: Data) -> PrivacyReport? {
        guard data.count <= maxEncodedBytes, var report = try? JSONDecoder().decode(Self.self, from: data),
              report.v == 1 else { return nil }
        // Catalogue ids are positive; anything else is dropped rather than shown.
        report.services.removeAll { $0.id <= 0 }
        return report
    }
}

/// One entry of the recent-blocks ring (D-12): at most 32, the last 10 minutes, memory only.
struct PrivacyRecentBlock: Codable, Equatable, Sendable {
    static let maxEntries = 32
    static let window = 600

    /// Seconds since the block, on the extension's clock (never a time of day).
    var age: Int
    var category: String
    var service: Int
}
