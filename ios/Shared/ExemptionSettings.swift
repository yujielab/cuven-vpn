import Foundation

// 例外网络 (domain exemptions), the parts both targets share: the user's settings, how they travel to the
// extension (the notification-preferences pattern: a provider message while the tunnel runs, a
// providerConfiguration copy, and the extension's own cache; the newest revision wins), and the
// gate that keeps exemptions out of high security mode. Foundation only, so the app's tests run it.
//
// Privacy: rules are names the user chose. They live in the app's defaults, the saved VPN
// configuration and the extension's cache, and are never logged.

extension TunnelConfiguration {
    /// providerConfiguration key: JSON `ExemptionSettings`. Not part of `VPNProfile`, so rules are
    /// never locked by a QR code, never dirty the draft and never restart the tunnel.
    static let exemptionsKey = "Exemptions"
}

/// One exempt domain: `domain` (normalized by the core) and, unless `exact`, its subdomains.
struct ExemptionRule: Codable, Hashable, Sendable, Identifiable {
    var domain: String
    var exact: Bool

    var id: String { (exact ? "=" : "*.") + domain }

    /// Whether this rule covers `name` (both normalized), ignoring the core's carve-outs.
    func covers(_ name: String) -> Bool {
        exact ? name == domain : (name == domain || name.hasSuffix("." + domain))
    }
}

struct ExemptionSettings: Equatable, Sendable {
    static let maxRules = 200
    /// The largest encoded form the decoder accepts.
    static let maxEncodedBytes = 64 * 1024

    /// The master switch. Turning it on or off changes the tunnel's DNS, so it restarts a running
    /// tunnel; rule edits apply live.
    var enabled = false
    var rules: [ExemptionRule] = []
    /// Assigned by the app and strictly increasing; the newest copy wins.
    var revision: UInt64 = 0

    /// Rules are in effect when the switch is on and there is at least one.
    var active: Bool { enabled && !rules.isEmpty }

    private struct Wire: Codable {
        var v: Int
        var enabled: Bool
        var revision: UInt64
        var rules: [ExemptionRule]
    }

    /// `{"enabled":…,"revision":…,"rules":[{"domain":…,"exact":…}],"v":1}` with sorted keys; the
    /// core reads the same shape.
    func encoded() -> Data {
        let wire = Wire(v: 1, enabled: enabled, revision: revision, rules: Array(rules.prefix(Self.maxRules)))
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return (try? encoder.encode(wire)) ?? Data()
    }

    var encodedString: String { String(decoding: encoded(), as: UTF8.self) }

    /// Rejects oversized input, another version and more than `maxRules` rules.
    static func decode(_ data: Data) -> ExemptionSettings? {
        guard !data.isEmpty, data.count <= maxEncodedBytes,
              let wire = try? JSONDecoder().decode(Wire.self, from: data),
              wire.v == 1, wire.rules.count <= maxRules else { return nil }
        return ExemptionSettings(enabled: wire.enabled, rules: wire.rules, revision: wire.revision)
    }

    /// The candidate with the highest revision (the first one on a tie); defaults when all are nil.
    static func newest(_ candidates: ExemptionSettings?...) -> ExemptionSettings {
        var best: ExemptionSettings?
        for case let candidate? in candidates {
            if let current = best, current.revision >= candidate.revision { continue }
            best = candidate
        }
        return best ?? ExemptionSettings()
    }

    /// A revision newer than `previous`: the wall clock in milliseconds, or `previous + 1` when the
    /// clock is behind it.
    static func nextRevision(after previous: UInt64, now: Date = Date()) -> UInt64 {
        let clock = UInt64(max(0, now.timeIntervalSince1970 * 1000))
        return max(clock, previous &+ 1)
    }
}

/// The settings in a process's own defaults: the app's copy, or the extension's cache.
struct ExemptionSettingsStore {
    static let storageKey = "ExemptionSettings"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    func load() -> ExemptionSettings? {
        defaults.data(forKey: Self.storageKey).flatMap(ExemptionSettings.decode)
    }

    func save(_ settings: ExemptionSettings) {
        defaults.set(settings.encoded(), forKey: Self.storageKey)
    }
}

/// The provider message that delivers settings: `"cuven.exempt.settings\n" + JSON`. Reply:
/// `"ok <applied revision>"` once the extension has stored them.
enum ExemptionMessage {
    static let settingsPrefix = "cuven.exempt.settings\n"

    static func encode(_ settings: ExemptionSettings) -> Data {
        Data(settingsPrefix.utf8) + settings.encoded()
    }

    /// nil for anything that is not a settings message.
    static func decode(_ data: Data) -> ExemptionSettings? {
        let prefix = Data(settingsPrefix.utf8)
        guard data.count > prefix.count, data.starts(with: prefix) else { return nil }
        return ExemptionSettings.decode(Data(data.dropFirst(prefix.count)))
    }

    static func reply(revision: UInt64) -> Data { Data("ok \(revision)".utf8) }

    /// The revision an `"ok <revision>"` reply reports.
    static func appliedRevision(_ reply: Data?) -> UInt64? {
        guard let reply, let text = String(data: reply, encoding: .utf8), text.hasPrefix("ok ") else { return nil }
        return UInt64(text.dropFirst(3))
    }
}

/// Where exemptions may apply (BRIEF6: never in 高安全模式).
enum ExemptionGate {
    /// A profile allows exemptions unless it is in high security mode. A smart profile may also
    /// carry `highSecurity == true`; smart mode is what counts then.
    static func allows(_ profile: VPNProfile) -> Bool {
        profile.smartMode || !profile.highSecurity
    }

    /// A session allows them when its primary and (if any) alternate profile do.
    static func allows(primary: VPNProfile, alternate: VPNProfile?) -> Bool {
        allows(primary) && (alternate.map(allows) ?? true)
    }

    /// Saving `new` over `old` leaves high security mode: rules that were inactive would start to
    /// apply, so the app switches exemptions off instead (CRITIQUE6 F22).
    static func leavesHighSecurity(old: VPNProfile?, new: VPNProfile) -> Bool {
        guard let old else { return false }
        return !allows(old) && allows(new)
    }

    /// A random synthetic resolver address in 198.19.255.0/24 (1–254), new for every tunnel start.
    static func randomResolverAddress<Generator: RandomNumberGenerator>(using generator: inout Generator) -> String {
        "198.19.255.\(UInt8.random(in: 1...254, using: &generator))"
    }
}
