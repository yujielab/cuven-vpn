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

extension ExemptionRule {
    /// Every name `other` covers, this rule covers too.
    func includes(_ other: ExemptionRule) -> Bool {
        exact ? (other.exact && other.domain == domain) : covers(other.domain)
    }
}

/// What the app does when a changed setting could not be sent to the running extension. The
/// extension also reads the settings from the saved configuration when it starts, but the app
/// writes that only while the tunnel is down, or before it restarts the tunnel itself.
enum ExemptionDelivery {
    enum Fallback: Equatable, Sendable {
        /// Write the saved configuration and restart the tunnel now, so a removed or narrowed rule
        /// stops connecting directly. Only under 始终开启, which keeps traffic blocked meanwhile.
        case restart
        /// Say that the change applies at the next connection, and that until then the tunnel
        /// keeps the old rules.
        case notice
        /// The tunnel is still connecting or reconnecting: the send that follows `.connected`
        /// delivers the change, and says so if it cannot.
        case retryWhenConnected
    }

    /// `narrows`: the change lets less traffic leave directly (`narrows(from:to:)`). `alwaysOn`:
    /// 始终开启 is saved. `connected`: the status was connected when the change was sent.
    static func fallback(narrows: Bool, alwaysOn: Bool, connected: Bool) -> Fallback {
        if narrows && alwaysOn { return .restart }
        return connected ? .notice : .retryWhenConnected
    }

    /// Whether a change from `previous` to `next` can change what a running tunnel does: rules are
    /// in effect before or after it, and exemptions are allowed at all (`allowed` is false in
    /// 高安全模式, where rules are dormant). A change that cannot is never worth a notice.
    static func affectsTunnel(from previous: ExemptionSettings, to next: ExemptionSettings, allowed: Bool) -> Bool {
        allowed && (previous.active || next.active)
    }

    /// The 例外规则 footer while changes cannot reach the extension live.
    enum Footer: Equatable, Sendable {
        /// Live delivery works, or nothing runs that a change could affect.
        case live
        /// 始终开启: removing or narrowing a rule restarts the tunnel; other changes wait.
        case restartOnNarrowing
        /// Without 始终开启 every change waits for the next connection.
        case nextConnection
    }

    static func footer(liveUnavailable: Bool, tunnelRunning: Bool, rulesInEffect: Bool, alwaysOn: Bool) -> Footer {
        guard liveUnavailable, tunnelRunning, rulesInEffect else { return .live }
        return alwaysOn ? .restartOnNarrowing : .nextConnection
    }

    /// `next` lets less traffic leave directly than `previous`: the switch went off while rules
    /// were in effect, or some name an old rule covered is covered by no new rule (a rule removed,
    /// narrowed or replaced). Adding rules and turning the switch on never narrow.
    static func narrows(from previous: ExemptionSettings, to next: ExemptionSettings) -> Bool {
        guard previous.active else { return false }
        guard next.active else { return true }
        return previous.rules.contains { old in !next.rules.contains { $0.includes(old) } }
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

    /// Whether a tunnel started from `profile` installs the 例外网络 layer, and with it the extension's
    /// plain resolver in place of DNS over HTTPS (D13-TRUTH). The same conditions as
    /// `PacketTunnelProvider.makeBypass`: the switch is on, the profile allows exemptions, its tunnel
    /// carries IPv4 and it has an IPv4 DNS server to forward to. An alternate profile can only narrow
    /// this (it must carry IPv4 too), so a preview from the primary alone may show plain DNS where
    /// the start installs DNS over HTTPS, never the reverse.
    static func installsResolver(enabled: Bool, profile: VPNProfile) -> Bool {
        guard enabled, allows(profile), let plan = try? TunnelNetworkPlan(profile: profile) else { return false }
        return plan.ipv4 != nil && plan.dnsServers.contains { !$0.contains(":") }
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

// MARK: - Capture (DESIGN6-capture §5)

/// The capture protocol: `"cuven.exempt.capture\n" + {"v":1,"op":…,"id":…}`; the reply is always JSON.
enum CaptureMessage {
    static let prefix = "cuven.exempt.capture\n"

    enum Operation: String {
        case start, status, stop, result, discard
    }

    static func encode(_ operation: Operation, id: String) -> Data {
        let request: [String: Any] = ["v": 1, "op": operation.rawValue, "id": id]
        let json = (try? JSONSerialization.data(withJSONObject: request, options: .sortedKeys)) ?? Data()
        return Data(prefix.utf8) + json
    }

    /// The JSON request of a capture message, or nil for any other message.
    static func request(_ data: Data) -> String? {
        let prefix = Data(prefix.utf8)
        guard data.count > prefix.count, data.count <= prefix.count + 256, data.starts(with: prefix) else { return nil }
        return String(data: data.dropFirst(prefix.count), encoding: .utf8)
    }

    /// The reply of an extension whose session has no 例外网络 layer.
    static func unavailable(_ reason: String) -> Data {
        Data(#"{"v":1,"state":"unavailable","reason":"\#(reason)"}"#.utf8)
    }
}

/// One captured name (DESIGN6-capture §4.1, §5.1); the app keeps these only in memory.
struct CaptureObservation: Codable, Equatable, Sendable {
    let n: String
    let c: Int
    let f: Int
    let l: Int
    let a: Int
    let s: Int
    let q: Int
    let b: Int
    let x: Int
}

/// The reply to every capture request.
struct CaptureStatus: Decodable, Equatable, Sendable {
    let v: Int
    let state: String
    let id: String
    let session: String
    let started: Int64
    let seconds: Int64
    let names: Int
    let dropped: Int
    let stop: String
    let expires: Int64
    let reason: String
    let obs: [CaptureObservation]?

    private enum CodingKeys: String, CodingKey {
        case v, state, id, session, started, seconds, names, dropped, stop, expires, reason, obs
    }

    init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        v = try values.decode(Int.self, forKey: .v)
        state = try values.decode(String.self, forKey: .state)
        id = try values.decodeIfPresent(String.self, forKey: .id) ?? ""
        session = try values.decodeIfPresent(String.self, forKey: .session) ?? ""
        started = try values.decodeIfPresent(Int64.self, forKey: .started) ?? 0
        seconds = try values.decodeIfPresent(Int64.self, forKey: .seconds) ?? 0
        names = try values.decodeIfPresent(Int.self, forKey: .names) ?? 0
        dropped = try values.decodeIfPresent(Int.self, forKey: .dropped) ?? 0
        stop = try values.decodeIfPresent(String.self, forKey: .stop) ?? ""
        expires = try values.decodeIfPresent(Int64.self, forKey: .expires) ?? 0
        reason = try values.decodeIfPresent(String.self, forKey: .reason) ?? ""
        obs = try values.decodeIfPresent([CaptureObservation].self, forKey: .obs)
    }

    static func decode(_ data: Data?) -> CaptureStatus? {
        guard let data, data.count <= 4 * 1024 * 1024 else { return nil }
        return try? JSONDecoder().decode(CaptureStatus.self, from: data)
    }
}

extension TunnelConfiguration {
    /// providerConfiguration key: a random id made when the app creates a configuration (the first
    /// save, and the first save after 「删除配置和密钥」), kept across later saves. Not a secret.
    static let generationKey = "Generation"
}

/// What the tunnel extension clears of its own preferences after the user deleted the
/// configuration (「删除配置和密钥」). The app cannot reach the extension's container and deletion needs
/// the tunnel down, so nothing can run then: the extension does it at the first start of the next
/// configuration. It remembers the generation of the configuration it last started with
/// (`generationKey`), and a different one means a new configuration: it clears first thing, before
/// anything else of the start reads its preferences or can fail, then records the new generation, so
/// it clears once. Before the device's first unlock after a restart (始终开启, on-demand) its
/// preferences cannot be read: it does nothing then, and decides at a later start. A configuration
/// saved by an older app has no generation and clears nothing; the app's next save gives it one, and
/// that configuration's first start then clears once (the exemption and notification copies come
/// back from the configuration; the notice log, alert budget and transport outcomes restart).
/// It clears the cached exemption rules (sites the user chose), the cached notification preferences,
/// the notice rate log, the alert budget and the transport outcomes. It keeps `moduleSeqFloor`: one
/// number that refuses older module data, not data about the user; clearing it would weaken that.
/// Until the next configuration starts (or the app is removed), the old values stay.
enum ExtensionErasure {
    /// The extension's record of the generations it started with, most recently started last, at
    /// most `remembered`: two configurations that both start (a duplicate the app has not removed
    /// yet) do not clear each other's copies at every switch. Only a generation never seen clears.
    /// A known one moves to the end when it starts (least recently used is dropped first), so one in
    /// daily use is never evicted by a fifth.
    static let generationStorageKey = "ConfigurationGeneration"
    static let remembered = 4

    static let clearedKeys = [
        ExemptionSettingsStore.storageKey, NotificationPreferencesStore.storageKey, TerminalNoticeGate.storageKey,
        AlertBudgetStore.storageKey, AdaptiveTransportSelector.storageKey,
    ]

    /// Whether a start with `generation` (the configuration's) clears, given the ones recorded.
    static func clears(generation: String?, recorded: [String]) -> Bool {
        guard let generation, !generation.isEmpty else { return false }
        return !recorded.contains(generation)
    }

    /// The recorded generations, oldest first.
    static func recorded(in defaults: UserDefaults) -> [String] {
        if let list = defaults.array(forKey: generationStorageKey) as? [String] { return list }
        return defaults.string(forKey: generationStorageKey).map { [$0] } ?? []
    }

    /// Clears when `generation` is new and records it; returns whether it cleared. `readable`: the
    /// process's preferences can be read (false before the first unlock).
    @discardableResult
    static func apply(generation: String?, defaults: UserDefaults = .standard,
                      readable: () -> Bool = preferencesReadable) -> Bool {
        guard let generation, !generation.isEmpty, readable() else { return false }
        let known = recorded(in: defaults)
        guard clears(generation: generation, recorded: known) else {
            // Known: move it to the end, writing only when it is not already there.
            if known.last != generation {
                defaults.set(known.filter { $0 != generation } + [generation], forKey: generationStorageKey)
            }
            return false
        }
        for key in clearedKeys { defaults.removeObject(forKey: key) }
        defaults.set(Array((known + [generation]).suffix(remembered)), forKey: generationStorageKey)
        return true
    }

    /// Whether this process's preferences file can be opened: it is protected until the first
    /// unlock after a restart, and reads of it then come back empty. No file yet: nothing is stored,
    /// so there is nothing a read could miss.
    static func preferencesReadable() -> Bool {
        guard let bundle = Bundle.main.bundleIdentifier else { return false }
        let path = NSHomeDirectory() + "/" + StorageManifest.preferencesFile(bundleIdentifier: bundle)
        guard FileManager.default.fileExists(atPath: path) else { return true }
        guard let handle = FileHandle(forReadingAtPath: path) else { return false }
        handle.closeFile()
        return true
    }

    /// A new generation for a configuration the app creates.
    static func makeGeneration() -> String { UUID().uuidString }
}
