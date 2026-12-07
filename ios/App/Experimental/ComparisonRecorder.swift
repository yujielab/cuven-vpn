import CryptoKit
import Foundation
import Observation

/// Where 对比测试 keeps its record between launches (`ComparisonRecord`). `ComparisonFileStore` is
/// the app's; tests keep it in memory.
protocol ComparisonStoring {
    func load() -> Data?
    func save(_ data: Data)
    func remove()
}

/// The key of the run's day tokens: 32 random bytes in a keychain item of this device only
/// (`ComparisonDayKeychain`), created when a run begins and removed when it ends, so the record can
/// tell days apart without keeping a date.
protocol ComparisonDayKeyStoring {
    func load() -> Data?
    /// A new random key replacing any earlier one; nil when it cannot be stored.
    func create() -> Data?
    func remove()
}

/// The one running 对比测试, fed by the controller and the speed test (ComparisonRun.swift).
///
/// Only connections the app starts take part: an on-demand start or one from iOS Settings passes
/// no options, so it runs with the saved configuration and is not counted. Arm B adds the feature
/// to that one connection through the start option `TunnelConfiguration.experimentsKey`; the
/// saved configuration never changes, and the core accepts an arm id only for a comparable feature
/// that never fails closed (`ExperimentalSet`).
///
/// The run belongs to the configuration saved when it began: once that changes (another setting,
/// another server, or the feature turned on in 实验性功能), the run pauses for good, so one table
/// never mixes configurations. The table survives relaunches as a `ComparisonRecord` (the feature
/// id and per-arm aggregates only); 结束对比, a deleted configuration and 「删除配置和密钥」 remove it.
@MainActor
@Observable
final class ComparisonRecorder {
    private(set) var run: ComparisonRun?
    /// The saved configuration changed since the run began; no connection is counted any more.
    private(set) var paused = false
    /// This launch removed a stored run whose feature can no longer be compared (for example a choice
    /// that runs today's behaviour until its gate opens). In memory only: the page says so once.
    private(set) var droppedRun = false
    /// A digest of the configuration the run belongs to (memory only); nil until a configuration
    /// is seen after a relaunch.
    @ObservationIgnored private var configuration: String?
    /// The tracked connection was started by the app with this run's arm.
    @ObservationIgnored private var tracking = false
    /// iOS's `connectedDate` of the tracked connection once it came up; another value later means
    /// the app missed its end (an on-demand restart while the app was in the background).
    @ObservationIgnored private var connectedSince: Date?
    /// The run before the latest start, in case that start fails to reach iOS.
    @ObservationIgnored private var beforeStart: ComparisonRun?
    @ObservationIgnored private let store: ComparisonStoring?
    @ObservationIgnored private let dayKeys: ComparisonDayKeyStoring?
    /// The key of this run's day tokens.
    @ObservationIgnored private var dayKey: Data?
    @ObservationIgnored var now: () -> Date = Date.init
    /// Reads one statistics snapshot of the running tunnel (`VPNController` asks the extension), for
    /// a run that counts only on one carrier (`ComparisonRun.carrierOnly`): when its connection
    /// comes up and before a speed test result is kept. nil: only 监控's readings are seen, and
    /// such a run keeps no speed test result.
    @ObservationIgnored var statsRequest: (@MainActor () async -> TunnelStatsSnapshot?)?
    @ObservationIgnored var calendar = Calendar.current

    /// - Parameters:
    ///   - speedTest: the model whose finished relay segments this recorder takes.
    ///   - store: where the record is kept; nil keeps it in memory only.
    ///   - dayKeys: where the day-token key is kept; nil keeps it in memory only.
    ///   - catalogue: the features a stored record may name; a record naming another is removed.
    init(speedTest: SpeedTestModel? = nil, store: ComparisonStoring? = nil, dayKeys: ComparisonDayKeyStoring? = nil,
         catalogue: [ExperimentalFeature] = []) {
        self.store = store
        self.dayKeys = dayKeys
        speedTest?.onRelayFinished = { [weak self] mbps in
            self?.observe(relayMbps: mbps)
        }
        speedTest?.onRelayStarted = { [weak self] in
            self?.relayStarted()
        }
        restore(catalogue)
    }

    private func restore(_ catalogue: [ExperimentalFeature]) {
        guard let store, let data = store.load() else { return }
        let record = ComparisonRecord.decode(data)
        if let record, !ExperimentalCatalog.candidates(catalogue).contains(where: { $0.id == record.feature }) {
            droppedRun = true
        }
        guard let record,
              let feature = ExperimentalCatalog.candidates(catalogue).first(where: {
                  $0.id == record.feature && $0.comparable && !$0.failsClosed && !$0.profile
              }),
              let key = dayKeys?.load(),
              let restored = ComparisonRun(record: record, feature: feature, now: now()) else {
            store.remove()
            dayKeys?.remove()
            return
        }
        run = restored
        dayKey = key
        paused = record.paused
    }

    /// The token of `date`'s day: HMAC-SHA256 of its ordinal under this run's key, hex.
    private func dayToken(_ date: Date) -> String {
        let key = SymmetricKey(data: dayKey ?? Data())
        let mac = HMAC<SHA256>.authenticationCode(for: Data("\(ComparisonRun.day(of: date, calendar: calendar))".utf8),
                                                  using: key)
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    private func persist() {
        guard let store else { return }
        guard var record = run?.record else {
            store.remove()
            return
        }
        record.paused = paused
        if let data = record.encoded { store.save(data) }
    }

    /// Starts comparing `feature` under the `saved` configuration, replacing any earlier run.
    func begin(_ feature: ExperimentalFeature, saved: VPNProfile) {
        // Only a feature both arms can differ in, and that never blocks traffic.
        guard feature.comparable, !feature.failsClosed, !feature.profile, !saved.highSecurity else { return }
        dayKey = dayKeys?.create() ?? Self.randomKey()
        run = ComparisonRun(feature: feature)
        configuration = Self.digest(saved)
        paused = false
        tracking = false
        connectedSince = nil
        persist()
    }

    /// Ends the run and forgets its table, on this device too.
    func clear() {
        run = nil
        configuration = nil
        paused = false
        tracking = false
        connectedSince = nil
        dayKey = nil
        store?.remove()
        dayKeys?.remove()
    }

    /// After a relaunch: the configuration the app read from iOS at launch, the only one a
    /// restored run may adopt. Called by `VPNController.load` before it sets the saved profile;
    /// nil when no configuration of this app exists, which ends the run.
    func adoptLoaded(_ profile: VPNProfile?) {
        guard run != nil else { return }
        guard let profile else {
            clear()
            return
        }
        if configuration == nil { configuration = Self.digest(profile) }
    }

    /// The saved configuration is now `profile` (saved or deleted). A change from the one the run
    /// belongs to pauses it, as does any configuration while a restored run has adopted none;
    /// no configuration ends it.
    func configurationSaved(_ profile: VPNProfile?) {
        guard run != nil else { return }
        guard let profile else {
            clear()
            return
        }
        if configuration == nil || Self.digest(profile) != configuration
            || profile.experiments.contains(run?.featureID ?? "") {
            pause()
        }
    }

    private func pause() {
        guard !paused else { return }
        paused = true
        persist()
    }

    /// The start option of a connection the app starts now with `saved`: the feature arm B adds
    /// (empty for arm A); nil when no run is counting (the option is then left out).
    func experimentsForAppStart(saved: VPNProfile?) -> String? {
        guard var current = run, !paused else { return nil }
        guard let saved, configuration != nil, Self.digest(saved) == configuration,
              !Set(saved.experiments).contains(current.featureID),
              !current.alternatives.contains(where: Set(saved.experiments).contains) else {
            // Close what was tracked without counting more.
            if tracking { ended(requestedByApp: false) }
            pause()
            return nil
        }
        beforeStart = current
        let date = now()
        let arm = current.start(at: date)
        run = current
        tracking = true
        connectedSince = nil
        persist()
        return arm == .b ? current.featureID : ""
    }

    /// The start that `experimentsForAppStart` prepared never reached iOS: forget it.
    func cancelAppStart() {
        guard tracking, let previous = beforeStart else { return }
        run = previous
        tracking = false
        beforeStart = nil
        persist()
    }

    /// The VPN is connected; `since` is iOS's `connectedDate`. Safe to call on every status read.
    func connected(since: Date?) {
        guard tracking, var current = run else { return }
        if let known = connectedSince {
            // The same connection, or one the app did not start after an end it missed.
            if since != known { ended(requestedByApp: false) }
            return
        }
        connectedSince = since
        let date = now()
        current.connected(at: date, day: dayToken(date))
        run = current
        persist()
        if current.gated { readCarrier() }
    }

    /// Asks for one statistics snapshot, then runs `then`.
    /// Asks for one statistics snapshot, then runs `then` with whether one came back (false
    /// without a request, or when it timed out or failed).
    private func readCarrier(then: ((_ fresh: Bool) -> Void)? = nil) {
        guard let statsRequest else {
            then?(false)
            return
        }
        Task { @MainActor [weak self] in
            let snapshot = await statsRequest()
            if let snapshot { self?.observe(snapshot) }
            then?(snapshot != nil)
        }
    }

    /// The VPN is down. `requestedByApp`: the app stopped it (disconnect, or a restart that applies
    /// settings).
    func ended(requestedByApp: Bool) {
        guard tracking, var current = run else { return }
        tracking = false
        connectedSince = nil
        current.end(at: now(), requestedByApp: requestedByApp)
        run = current
        persist()
    }

    /// A statistics snapshot of the running tunnel.
    func observe(_ snapshot: TunnelStatsSnapshot) {
        guard tracking, var current = run else { return }
        if let fallbacks = snapshot.carrierFallbacks { current.observe(switches: fallbacks) }
        if let wakes = snapshot.wakes { current.observe(wakes: wakes.solomon, redials: wakes.redials) }
        let counted = current.pendingCounts
        current.observe(carrier: snapshot.carrier, transport: snapshot.transport, experiments: snapshot.experiments)
        run = current
        if current.pendingCounts != counted { persist() }
    }

    /// A relay-segment speed test starts: the carrier reading it will be judged against is the
    /// latest one now (the connection's first, or 监控's).
    func relayStarted() {
        guard tracking, var current = run else { return }
        current.relayStarted()
        run = current
    }

    /// A relay-segment speed test that finished. A run that counts on one carrier first reads the
    /// carrier the connection is on now.
    func observe(relayMbps: Double) {
        guard tracking, let current = run else { return }
        guard current.gated else {
            record(relayMbps: relayMbps)
            return
        }
        // The reply may come after the connection ended and another began: keep it for this one only.
        let startedAt = current.pendingStart
        // Without a fresh reading the carrier after the test is unknown: an unseen fallback to TCP
        // could have carried it, so the result is dropped.
        readCarrier { [weak self] fresh in
            if fresh { self?.record(relayMbps: relayMbps, startedAt: startedAt) }
        }
    }

    private func record(relayMbps: Double, startedAt: Date? = nil) {
        guard tracking, var current = run else { return }
        current.observe(relayMbps: relayMbps, startedAt: startedAt)
        run = current
        persist()
    }

    /// 32 bytes from the system's secure generator.
    nonisolated static func randomKey() -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    /// The digest of a saved configuration: SHA-256 of its JSON with sorted keys. Memory only.
    /// 始终开启 is left out: it decides when iOS connects, not how, and a disconnect from the app
    /// saves it off.
    static func digest(_ profile: VPNProfile) -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let normalized = try? profile.withAlwaysOn(false), let data = try? encoder.encode(normalized) else {
            return nil
        }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
