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
    @ObservationIgnored var now: () -> Date = Date.init

    /// - Parameters:
    ///   - speedTest: the model whose finished relay segments this recorder takes.
    ///   - store: where the record is kept; nil keeps it in memory only.
    ///   - catalogue: the features a stored record may name; a record naming another is removed.
    init(speedTest: SpeedTestModel? = nil, store: ComparisonStoring? = nil, catalogue: [ExperimentalFeature] = []) {
        self.store = store
        speedTest?.onRelayFinished = { [weak self] mbps in
            self?.observe(relayMbps: mbps)
        }
        restore(catalogue)
    }

    private func restore(_ catalogue: [ExperimentalFeature]) {
        guard let store, let data = store.load() else { return }
        guard let record = ComparisonRecord.decode(data),
              let feature = catalogue.first(where: { $0.id == record.feature && $0.comparable && !$0.failsClosed }),
              let restored = ComparisonRun(record: record, feature: feature, now: now()) else {
            store.remove()
            return
        }
        run = restored
        paused = record.paused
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
        store?.remove()
    }

    /// The saved configuration is now `profile` (loaded, saved or deleted). A run adopts the first
    /// one it sees after a relaunch; any other pauses it; no configuration ends it.
    func configurationSaved(_ profile: VPNProfile?) {
        guard run != nil else { return }
        guard let profile else {
            clear()
            return
        }
        let digest = Self.digest(profile)
        if configuration == nil {
            configuration = digest
        } else if digest != configuration || profile.experiments.contains(run?.featureID ?? "") {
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
        if configuration == nil, let saved { configuration = Self.digest(saved) }
        guard let saved, Self.digest(saved) == configuration, !saved.experiments.contains(current.featureID) else {
            // Close what was tracked without counting more.
            if tracking { ended(requestedByApp: false) }
            pause()
            return nil
        }
        beforeStart = current
        let date = now()
        let arm = current.start(at: date, day: ComparisonRun.day(of: date))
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
        current.connected(at: date, day: ComparisonRun.day(of: date))
        run = current
        persist()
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
        guard tracking, var current = run, let fallbacks = snapshot.carrierFallbacks else { return }
        current.observe(switches: fallbacks)
        run = current
    }

    /// A relay-segment speed test that finished.
    func observe(relayMbps: Double) {
        guard tracking, var current = run else { return }
        current.observe(relayMbps: relayMbps)
        run = current
        persist()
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
