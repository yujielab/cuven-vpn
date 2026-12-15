import Foundation
import Observation

/// 诊断与安全 › 模型 (SPEC11 §3.5): checks for module updates, downloads and evaluates a version,
/// activates or rolls it back, and hands the active modules to the tunnel extension.
///
/// - The network is used only when the user taps 「检查更新」, 「更新」 or 「下载并评测」: no background or
///   automatic check. The files come from `ModuleSource` (the core's single base URL) over an
///   ephemeral session; while the VPN is connected the requests go through the tunnel.
/// - Only signed data is downloaded (weights, lists, parameters), never code. The core verifies
///   the index signature, expiry and seq, then each package's size, SHA-256 and bounds, and runs
///   the evaluation cases; this type never trusts a byte the core has not accepted.
/// - After an activation or a rollback, the core's export is written to the keychain item the
///   extension reads when the tunnel starts (`ModuleExtensionDelivery`), so a change applies at the
///   next connection.
/// - Nothing here is persisted: the time of the last check and the decisions of 「暂不」 live in
///   memory. The history is the core's (ids, versions and times, in the module directory).
/// - After every core call that may write the module directory (opening it, accepting an index,
///   staging, activating, rolling back), the directory and its files are sealed again: complete data protection and no
///   backup (DESIGN13 H9). The core replaces files atomically, and a replaced file is a new file.
@MainActor
@Observable
final class ModuleUpdater {
    enum CheckState: Equatable, Sendable {
        case never
        case checking
        /// Every module is on the newest published version.
        case upToDate
        /// `count` modules have a newer version.
        case updates(Int)
        /// The source could not be reached or answered with an error status.
        case unavailable(String)
        /// The index failed verification (signature, expiry, rollback, format).
        case rejected(String)

        var isChecking: Bool { self == .checking }
    }

    enum Activity: Equatable, Sendable {
        case downloading, evaluating, activating, rollingBack
    }

    /// What the last activation or rollback did, for the 「下次连接生效」 toast.
    struct Applied: Equatable, Sendable {
        enum Kind: Equatable, Sendable { case activated, rolledBack }
        let moduleID: String
        let title: String
        /// The version now in use.
        let version: Int64
        let kind: Kind
        let delivery: ModuleDeliveryResult
        /// Distinguishes two toasts with the same text.
        let serial: Int

        /// 「已启用 v2」 or 「已恢复 v1」.
        var headline: String {
            switch kind {
            case .activated: "已启用 \(title) v\(version)"
            case .rolledBack: "已恢复 \(title) v\(version)"
            }
        }

        var detail: String {
            switch delivery {
            case .delivered, .deferred: "下次连接生效"
            case .failed: "还没有交给隧道扩展"
            }
        }
    }

    private(set) var modules: [ModuleEntry] = []
    private(set) var history: [ModuleEvent] = []
    private(set) var check: CheckState = .never
    private(set) var lastChecked: Date?
    /// The newest newer version per module id, from the last verified index.
    private(set) var updates: [String: ModuleIndexCheck.Available] = [:]
    private(set) var activities: [String: Activity] = [:]
    /// The comparison of each module's staged candidate (absent when none is staged).
    private(set) var comparisons: [String: ModuleComparison] = [:]
    /// The last refusal per module (download, verification, activation), in the core's words.
    private(set) var failures: [String: String] = [:]
    private(set) var applied: Applied?
    /// Modules whose last activation or rollback has not reached the extension: the keychain
    /// refused the export, so the next connection still uses the versions delivered before. Cleared
    /// once a later delivery succeeds.
    private(set) var undelivered: Set<String> = []
    /// The registry could not open its directory or reset its state; nil when fine.
    private(set) var setupProblem: String?
    private(set) var loaded = false

    let source: ModuleSource?

    @ObservationIgnored private let core: ModuleCore
    @ObservationIgnored private let transport: ModuleTransport
    @ObservationIgnored private let delivery: ModuleExtensionDelivery
    @ObservationIgnored private let directory: @Sendable () throws -> URL
    @ObservationIgnored private let seal: @Sendable (URL) -> Void
    @ObservationIgnored private let now: () -> Date
    /// The index bytes the core accepted last, for the package paths.
    @ObservationIgnored private var verifiedIndex: Data?
    /// Candidates the user answered 「暂不」 for in this run ("id#version").
    @ObservationIgnored private var dismissed: Set<String> = []
    @ObservationIgnored private var loading: Task<Void, Never>?
    /// The last delivery to the extension; each one waits for the one before it, so an older
    /// export never lands after a newer one.
    @ObservationIgnored private var lastDelivery: Task<ModuleDeliveryResult, Never>?
    @ObservationIgnored private var appliedSerial = 0

    /// - Parameter seal: protects the module directory after a write (`StorageProtection.seal`).
    init(core: ModuleCore, transport: ModuleTransport, delivery: ModuleExtensionDelivery,
         directory: @escaping @Sendable () throws -> URL,
         seal: @escaping @Sendable (URL) -> Void = { StorageProtection.seal($0) },
         now: @escaping () -> Date = Date.init) {
        self.core = core
        self.transport = transport
        self.delivery = delivery
        self.directory = directory
        self.seal = seal
        self.now = now
        source = ModuleSource(core.sourceDefault())
    }

    // MARK: Derived

    /// The replaceable modules, in the core's order.
    var replaceable: [ModuleEntry] { modules.filter(\.isReplaceable) }
    /// The fixed security components.
    var fixedComponents: [ModuleEntry] { modules.filter { $0.kind == .fixed } }

    /// Cuven Sulfur's row, when the core has one.
    var sulfur: ModuleEntry? { modules.first { $0.id == ModuleEntry.sulfurID } }

    /// The newer Sulfur version the last check offered, or a downloaded one that waits.
    var sulfurOffered: Int64? {
        updates[ModuleEntry.sulfurID]?.version ?? comparisons[ModuleEntry.sulfurID]?.candidate?.version
    }

    /// The other modules 模型 still shows under Sulfur's card: only those with something to do (an
    /// update, a decision, a problem, or a downloaded version to restore). The modules Sulfur
    /// replaces never show; their history stays in 版本记录.
    var modulesNeedingAttention: [ModuleEntry] {
        guard let sulfur else { return replaceable }
        return replaceable.filter { m in
            m.id != sulfur.id && !sulfur.supersedes.contains(m.id) && m.supersededBy.isEmpty &&
                (updates[m.id] != nil || comparisons[m.id] != nil || failures[m.id] != nil ||
                    m.isOnDownloadedVersion || m.status == .fallback)
        }
    }

    /// Staged candidates still waiting for a decision (the 模型 count in the segmented control).
    var pendingCount: Int { comparisons.count }

    func comparison(for id: String) -> ModuleComparison? { comparisons[id] }

    // MARK: Loading

    /// Opens the registry once (Application Support/Modules) and reads the modules and the history.
    /// Later calls wait for the first.
    func load() async {
        if let loading {
            await loading.value
            return
        }
        let task = Task { await self.openRegistry() }
        loading = task
        await task.value
    }

    private func openRegistry() async {
        let core = core
        let directory = directory
        let seal = seal
        let problem: String? = await Task.detached {
            do {
                let url = try directory()
                defer { seal(url) }
                try core.initialize(directory: url.path)
                return nil
            } catch {
                return error.localizedDescription
            }
        }.value
        setupProblem = problem
        await refresh()
        loaded = true
    }

    /// Reads the modules and the history again, and evaluates staged candidates that have no
    /// comparison yet (after a relaunch, for example). Local only: nothing is fetched.
    func refresh() async {
        let core = core
        let (listJSON, historyJSON) = await Task.detached { (core.list(), core.history()) }.value
        modules = ModuleJSON.decode([ModuleEntry].self, from: listJSON) ?? []
        history = ModuleJSON.decode([ModuleEvent].self, from: historyJSON) ?? []
        // A comparison whose candidate is no longer staged (activated, rolled back) goes away.
        for (id, comparison) in comparisons {
            let module = modules.first { $0.id == id }
            let stillStaged = comparison.candidate.map { candidate in
                module.map { $0.stagedVersions.contains(candidate.version) && candidate.version > $0.activeVersion } ?? false
            } ?? false
            if !stillStaged { comparisons[id] = nil }
        }
        for module in replaceable where comparisons[module.id] == nil && activities[module.id] == nil {
            guard let version = module.newestStagedCandidate, !dismissed.contains(key(module.id, version)) else { continue }
            await evaluate(module.id, version: version, title: module.title)
        }
    }

    // MARK: Check

    /// 「检查更新」: fetches and verifies the signed index. Only on the user's tap.
    func checkForUpdates() async {
        guard !check.isChecking else { return }
        guard let source else {
            check = .unavailable("模块源无效")
            return
        }
        check = .checking
        let transport = transport
        do {
            async let index = transport.fetch(source.indexURL, maxBytes: ModuleSource.maxIndexBytes)
            async let signature = transport.fetch(source.signatureURL, maxBytes: ModuleSource.maxSignatureBytes)
            let (indexData, signatureData) = try await (index, signature)
            let core = core
            let result: Result<String, Error> = await Task.detached {
                Result { try core.checkIndex(indexData, signature: signatureData) }
            }.value
            // An accepted index and its signature are stored in the module directory.
            await sealDirectory()
            lastChecked = now()
            switch result {
            case .success(let json):
                guard let checked = ModuleJSON.decode(ModuleIndexCheck.self, from: json) else {
                    check = .rejected("无法读取更新索引")
                    return
                }
                verifiedIndex = indexData
                var newest: [String: ModuleIndexCheck.Available] = [:]
                for entry in checked.updates { newest[entry.id] = entry }
                updates = newest
                check = newest.isEmpty ? .upToDate : .updates(newest.count)
            case .failure(let error):
                check = .rejected(error.localizedDescription)
            }
        } catch let error as ModuleFetchError {
            lastChecked = now()
            check = .unavailable(error.message)
        } catch {
            lastChecked = now()
            check = .unavailable(ModuleFetchError.unreachable.message)
        }
    }

    // MARK: Download and evaluate

    /// What 「下载并评测」 came to.
    enum DownloadOutcome: Equatable, Sendable {
        /// Nothing ran (busy, or no update to fetch).
        case skipped
        /// The package could not be fetched; nothing was judged.
        case unavailable
        /// The core refused the package (signature, hash, format, bounds or proofs).
        case refused
        /// Downloaded, verified and evaluated (the comparison may still block it).
        case evaluated
    }

    /// The one line Cuven Sulfur's card shows when a new version did not pass (owner's brief).
    nonisolated static let updateNotPassed = "新版本未通过检测，继续使用当前版本"

    /// 「更新」 (Cuven Sulfur's card): one tap downloads the newest version, has the core check its
    /// signature and hash and re-run its proofs, evaluates it against the version in use on the
    /// device, and enables it only when all of that passes. Otherwise the version in use stays and
    /// the card says 「新版本未通过检测，继续使用当前版本」. Nothing leaves the device but the
    /// package request 「检查更新」 already makes.
    func update(_ id: String) async {
        guard activities[id] == nil else { return }
        if updates[id] != nil {
            switch await downloadAndEvaluate(id) {
            case .skipped, .unavailable:
                return
            case .refused:
                failures[id] = Self.updateNotPassed
                return
            case .evaluated:
                break
            }
        }
        guard let comparison = comparisons[id], let candidate = comparison.candidate else {
            // The evaluation itself failed: the version in use stays.
            if failures[id] != nil { failures[id] = Self.updateNotPassed }
            return
        }
        guard comparison.canActivate else {
            dismiss(id)
            failures[id] = Self.updateNotPassed
            return
        }
        await activate(id)
        if failures[id] != nil, modules.first(where: { $0.id == id })?.activeVersion != candidate.version {
            failures[id] = Self.updateNotPassed
        }
    }

    /// 「下载并评测」: fetches the newest version of `id`, has the core verify and store it, and
    /// evaluates it against the version in use.
    @discardableResult
    func downloadAndEvaluate(_ id: String) async -> DownloadOutcome {
        guard activities[id] == nil, let update = updates[id] else { return .skipped }
        failures[id] = nil
        // Already downloaded and verified (the user said 「暂不」 before): evaluate it again.
        if isStaged(id, version: update.version) {
            dismissed.remove(key(id, update.version))
            await evaluate(id, version: update.version, title: update.title)
            return .evaluated
        }
        guard let source, let index = verifiedIndex,
              let file = ModuleSource.packageFile(id: id, version: update.version, inIndex: index),
              let url = source.packageURL(file: file) else {
            failures[id] = "更新索引中没有这个版本"
            return .unavailable
        }
        activities[id] = .downloading
        // Never more than the signed size (the core checks it exactly) or the package cap.
        let cap = update.size > 0 ? min(Int(update.size), ModuleSource.maxPackageBytes) : ModuleSource.maxPackageBytes
        let package: Data
        do {
            package = try await transport.fetch(url, maxBytes: cap)
        } catch {
            activities[id] = nil
            failures[id] = (error as? ModuleFetchError ?? .unreachable).message
            return .unavailable
        }
        activities[id] = .evaluating
        let core = core
        let version = update.version
        let staged: Error? = await Task.detached {
            do {
                try core.stage(id: id, version: version, package: package)
                return nil
            } catch {
                return error
            }
        }.value
        await sealDirectory()
        if let staged {
            activities[id] = nil
            failures[id] = staged.localizedDescription
            await refresh()
            return .refused
        }
        dismissed.remove(key(id, version))
        activities[id] = nil
        await evaluate(id, version: version, title: update.title)
        await refresh()
        return .evaluated
    }

    private func evaluate(_ id: String, version: Int64, title: String) async {
        activities[id] = .evaluating
        let core = core
        let result: Result<String, Error> = await Task.detached {
            Result { try core.evaluate(id: id, version: version) }
        }.value
        activities[id] = nil
        switch result {
        case .success(let json):
            guard let comparison = ModuleJSON.decode(ModuleComparison.self, from: json) else {
                failures[id] = "无法读取\(title)的评测结果"
                return
            }
            comparisons[id] = comparison.candidate == nil ? nil : comparison
        case .failure(let error):
            failures[id] = error.localizedDescription
        }
    }

    // MARK: Decide

    /// 「启用 vN」: activates the staged candidate whose required cases all pass, then hands the
    /// active modules to the extension.
    func activate(_ id: String) async {
        guard activities[id] == nil, let comparison = comparisons[id], let candidate = comparison.candidate,
              comparison.canActivate else { return }
        activities[id] = .activating
        failures[id] = nil
        let core = core
        let version = candidate.version
        let result: Error? = await Task.detached {
            do {
                try core.activate(id: id, version: version)
                return nil
            } catch {
                return error
            }
        }.value
        await sealDirectory()
        activities[id] = nil
        if let result {
            failures[id] = result.localizedDescription
            await refresh()
            return
        }
        comparisons[id] = nil
        updates[id] = nil
        await refresh()
        let delivery = await syncExtension()
        if delivery == .failed { undelivered.insert(id) }
        announce(Applied(moduleID: id, title: comparison.title, version: version, kind: .activated,
                         delivery: delivery, serial: 0))
        recount()
    }

    /// 「暂不」: hides the candidate's comparison for this run. The version stays staged, so the
    /// history keeps it under 待处理.
    func dismiss(_ id: String) {
        guard let candidate = comparisons[id]?.candidate else { return }
        dismissed.insert(key(id, candidate.version))
        comparisons[id] = nil
    }

    /// 「查看评测」 on a pending history entry: evaluates a version that is already downloaded and
    /// staged again (after 「暂不」 or a relaunch), without fetching anything.
    func review(_ id: String, version: Int64) async {
        guard activities[id] == nil, isStaged(id, version: version) else { return }
        dismissed.remove(key(id, version))
        failures[id] = nil
        let title = modules.first(where: { $0.id == id })?.title ?? id
        await evaluate(id, version: version, title: title)
    }

    /// 「恢复内置版本」 and ↶ 撤销: back to the previous active version or the built-in one.
    func rollback(_ id: String) async {
        guard activities[id] == nil, let module = modules.first(where: { $0.id == id }),
              module.isOnDownloadedVersion else { return }
        activities[id] = .rollingBack
        failures[id] = nil
        let core = core
        let result: Error? = await Task.detached {
            do {
                try core.rollback(id: id)
                return nil
            } catch {
                return error
            }
        }.value
        await sealDirectory()
        activities[id] = nil
        if let result {
            failures[id] = result.localizedDescription
            await refresh()
            return
        }
        await refresh()
        let delivery = await syncExtension()
        if delivery == .failed { undelivered.insert(id) }
        let version = modules.first(where: { $0.id == id })?.activeVersion ?? module.builtinVersion
        announce(Applied(moduleID: id, title: module.title, version: version, kind: .rolledBack,
                         delivery: delivery, serial: 0))
    }

    func dismissApplied() {
        applied = nil
    }

    // MARK: Extension

    /// Writes the core's export for the extension into the keychain. Called after an activation
    /// or a rollback, at launch, when a server is saved and from 「重试」, so the extension's copy
    /// follows the app.
    ///
    /// It opens the registry first: before `ModulesInit` the core holds built-ins only, and that
    /// export would replace the extension's copy with nothing. Deliveries run one after another, and
    /// each exports when its turn comes, so the item always ends with the newest state.
    @discardableResult
    func syncExtension() async -> ModuleDeliveryResult {
        await load()
        let previous = lastDelivery
        let core = core
        let delivery = delivery
        let task = Task { @MainActor () -> ModuleDeliveryResult in
            _ = await previous?.value
            let blob: Data? = await Task.detached { try? core.exportForExtension() }.value
            guard let blob else { return .failed }
            return await delivery.deliver(blob)
        }
        lastDelivery = task
        let result = await task.value
        // The export carries every module, so one that lands brings all earlier changes along.
        if result != .failed { undelivered.removeAll() }
        return result
    }

    // MARK: Helpers

    /// Seals the module directory again after a write (DESIGN13 H9), also after a refused one: a
    /// failed call may still have replaced the state or the history.
    private func sealDirectory() async {
        let directory = directory
        let seal = seal
        await Task.detached {
            if let url = try? directory() { seal(url) }
        }.value
    }

    private func announce(_ value: Applied) {
        appliedSerial += 1
        applied = Applied(moduleID: value.moduleID, title: value.title, version: value.version, kind: value.kind,
                          delivery: value.delivery, serial: appliedSerial)
    }

    /// After an activation the update count drops.
    private func recount() {
        if case .updates = check {
            check = updates.isEmpty ? .upToDate : .updates(updates.count)
        }
    }

    private func key(_ id: String, _ version: Int64) -> String { "\(id)#\(version)" }

    /// `version` of `id` is staged and above the version in use.
    func isStaged(_ id: String, version: Int64) -> Bool {
        guard let module = modules.first(where: { $0.id == id }) else { return false }
        return module.stagedVersions.contains(version) && version > module.activeVersion
    }
}
