import Foundation
import XCTest
@testable import Cuven

/// 诊断与安全 › 模型 (SPEC11 §3.5): the core's JSON as the app decodes it, the source rules, the
/// history filter, and `ModuleUpdater`'s state machine on a fake core, transport and keychain.
final class ModuleUpdaterTests: XCTestCase {
    // MARK: Decoding

    func testDecodesModulesAndFixedComponents() throws {
        let modules = try XCTUnwrap(ModuleJSON.decode([ModuleEntry].self, from: Self.listJSON(shaperActive: 2, staged: [3])))
        XCTAssertEqual(modules.map(\.id), ["shaper", "throttle", "certificate-pinning"])
        let shaper = modules[0]
        XCTAssertEqual(shaper.kind, .model)
        XCTAssertEqual(shaper.status, .active)
        XCTAssertTrue(shaper.isReplaceable)
        XCTAssertTrue(shaper.isOnDownloadedVersion)
        XCTAssertEqual(shaper.versionChip, "已启用 v2")
        XCTAssertEqual(shaper.newestStagedCandidate, 3)
        XCTAssertEqual(shaper.group, "智能模块")

        let throttle = modules[1]
        XCTAssertEqual(throttle.kind, .params)
        XCTAssertEqual(throttle.versionChip, "内置 v1")
        XCTAssertFalse(throttle.isOnDownloadedVersion)
        XCTAssertNil(throttle.newestStagedCandidate)
        XCTAssertEqual(throttle.params.count, 1)
        XCTAssertEqual(throttle.params[0].fraction, (2 - 1) / 9.0, accuracy: 1e-9)

        let pinning = modules[2]
        XCTAssertEqual(pinning.kind, .fixed)
        XCTAssertFalse(pinning.isReplaceable)
    }

    func testUnknownValuesDoNotBreakDecoding() throws {
        let json = #"[{"id":"future","kind":"weights","status":"quarantined","extra":{"a":1}}]"#
        let modules = try XCTUnwrap(ModuleJSON.decode([ModuleEntry].self, from: json))
        XCTAssertEqual(modules[0].kind, .other("weights"))
        XCTAssertEqual(modules[0].status, .other("quarantined"))
        XCTAssertFalse(modules[0].isReplaceable)
        XCTAssertEqual(modules[0].title, "future")
        XCTAssertNil(ModuleJSON.decode([ModuleEntry].self, from: "not json"))
    }

    func testDecodesTheComparisonAndFiltersItsCases() throws {
        let comparison = try XCTUnwrap(ModuleJSON.decode(ModuleComparison.self, from: Self.comparisonJSON(blocking: [])))
        XCTAssertEqual(comparison.live.label, "v1 · 使用中")
        XCTAssertEqual(comparison.live.passRate, 0.5, accuracy: 1e-9)
        XCTAssertEqual(comparison.candidate?.version, 2)
        XCTAssertEqual(comparison.candidate?.passRate ?? 0, 0.75, accuracy: 1e-9)
        XCTAssertEqual(comparison.deltaText, "+25 分")
        XCTAssertTrue(comparison.canActivate)
        XCTAssertEqual(comparison.count(.all), 4)
        XCTAssertEqual(comparison.cases(.changed).map(\.name), ["fixed", "regressed"])
        XCTAssertEqual(comparison.cases(.failingInCandidate).map(\.name), ["regressed", "still failing"])
        XCTAssertEqual(comparison.cases[0].change, .fixed)
        XCTAssertEqual(comparison.cases[3].change, .unchangedFail)

        let blocked = try XCTUnwrap(ModuleJSON.decode(ModuleComparison.self,
                                                      from: Self.comparisonJSON(blocking: ["必需用例「regressed」未通过"])))
        XCTAssertFalse(blocked.canActivate)
    }

    func testTheLiveColumnAloneCannotBeActivated() throws {
        let json = #"{"id":"shaper","title":"神经网络流量整形模型","live":{"version":1,"label":"v1 · 使用中","passed":3,"total":3,"avgScore":1},"deltaPoints":0,"cases":[{"name":"a","input":"","required":true,"live":{"pass":true,"score":1,"output":"ok"}}],"blocking":[]}"#
        let comparison = try XCTUnwrap(ModuleJSON.decode(ModuleComparison.self, from: json))
        XCTAssertNil(comparison.candidate)
        XCTAssertNil(comparison.cases[0].candidate)
        XCTAssertNil(comparison.cases[0].change)
        XCTAssertFalse(comparison.canActivate)
        XCTAssertEqual(comparison.deltaText, "±0 分")
        XCTAssertEqual(comparison.count(.changed), 0)
    }

    func testHistoryFilterAndUndo() throws {
        let modules = try XCTUnwrap(ModuleJSON.decode([ModuleEntry].self, from: Self.listJSON(shaperActive: 2, staged: [3])))
        let history = try XCTUnwrap(ModuleJSON.decode([ModuleEvent].self, from: Self.historyJSON))
        XCTAssertEqual(history.count, 5)
        XCTAssertEqual(history[0].kind, .staged)
        XCTAssertEqual(history[0].versionsText, "v2 → v3")
        XCTAssertNotNil(history[0].at)
        XCTAssertEqual(history[1].kind.tag, "已启用")

        // v3 is still staged above the active v2: pending. The staged v2 was activated since.
        let pending = ModuleHistoryFilter.pending.apply(history, modules: modules)
        XCTAssertEqual(pending.map(\.to), [3])
        XCTAssertEqual(ModuleHistoryFilter.handled.apply(history, modules: modules).count, 4)
        XCTAssertEqual(ModuleHistoryFilter.all.apply(history, modules: modules).count, 5)

        // Only the activation in use has ↶ 撤销; the superseded one does not (VISUAL11 SD5).
        let undoable = history.filter {
            ModuleHistoryFilter.undoableActivation(for: $0, in: history, modules: modules)
        }
        XCTAssertEqual(undoable.map(\.to), [2])
        XCTAssertEqual(undoable.first?.from, 1)
    }

    func testIndexCheckKeepsTheNewestNewerVersionPerModule() throws {
        let json = #"{"seq":7,"expires":"2027-12-02T00:00:00Z","available":[{"id":"shaper","version":1,"newer":false},{"id":"shaper","version":2,"newer":true},{"id":"throttle","version":3,"newer":true,"size":900},{"id":"shaper","version":4,"newer":true}]}"#
        let check = try XCTUnwrap(ModuleJSON.decode(ModuleIndexCheck.self, from: json))
        XCTAssertEqual(check.seq, 7)
        XCTAssertEqual(check.updates.map(\.id), ["shaper", "throttle"])
        XCTAssertEqual(check.updates.map(\.version), [4, 3])
    }

    // MARK: Source

    func testSourceURLsAndPackagePaths() throws {
        let source = try XCTUnwrap(ModuleSource("https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/"))
        XCTAssertEqual(source.host, "raw.githubusercontent.com")
        XCTAssertEqual(source.indexURL.absoluteString, "https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/index.json")
        XCTAssertEqual(source.signatureURL.absoluteString, "https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/index.json.sig")
        XCTAssertEqual(source.packageURL(file: "packages/shaper-2.json")?.absoluteString,
                       "https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/packages/shaper-2.json")
        // A base without the trailing slash means the same.
        XCTAssertEqual(ModuleSource("https://r2.example.com/modules")?.indexURL.absoluteString,
                       "https://r2.example.com/modules/index.json")

        for bad in ["../index.json", "packages/../x", "packages/", "packages/.hidden", "packages/A.json",
                    "https://evil.example/x", "packages/a?b", "packages/a/b", "other/a.json"] {
            XCTAssertNil(source.packageURL(file: bad), bad)
        }
        XCTAssertNil(ModuleSource("http://insecure.example/modules/"))
        XCTAssertNil(ModuleSource("not a url"))
        XCTAssertNil(ModuleSource(""))
    }

    func testPackageFileComesFromTheVerifiedIndex() {
        let index = Data(Self.indexJSON.utf8)
        XCTAssertEqual(ModuleSource.packageFile(id: "shaper", version: 2, inIndex: index), "packages/shaper-2.json")
        XCTAssertNil(ModuleSource.packageFile(id: "shaper", version: 9, inIndex: index))
        XCTAssertNil(ModuleSource.packageFile(id: "shaper", version: 2, inIndex: Data("{".utf8)))
    }

    // MARK: Presentation

    func testComponentGroupsAndParameterText() throws {
        let modules = try XCTUnwrap(ModuleJSON.decode([ModuleEntry].self, from: Self.listJSON(shaperActive: 1, staged: [])))
        let groups = ComponentGroups.make(modules)
        XCTAssertEqual(groups.map(\.title), ["智能模块", "传输加密"])
        XCTAssertEqual(groups[0].entries.map(\.id), ["shaper", "throttle"])

        XCTAssertEqual(ParamFormat.value(3, unit: "%"), "3%")
        XCTAssertEqual(ParamFormat.value(1.5, unit: ""), "1.5")
        XCTAssertEqual(ParamFormat.value(120, unit: "ms"), "120 ms")
        XCTAssertEqual(ParamFormat.value(0.05, unit: ""), "0.05")
        XCTAssertEqual(ParamFormat.value(-0.5, unit: ""), "-0.5")
        XCTAssertEqual(ParamFormat.trimmed(.nan), "–")
        let param = ModuleParam(key: "suspectLoss", title: "可疑丢包率", value: 3, min: 1, max: 10, unit: "%")
        XCTAssertEqual(ParamFormat.spoken(param), "可疑丢包率 3%，范围 1% 到 10%")
    }

    // MARK: Updater

    @MainActor
    func testLoadOpensTheRegistryOnceAndReadsModules() async throws {
        let world = World()
        try await Self.within(30, "load") { await world.updater.load() }
        try await Self.within(30, "load") { await world.updater.load() }
        XCTAssertEqual(world.core.calls(named: "initialize"), 1)
        XCTAssertTrue(world.updater.loaded)
        XCTAssertEqual(world.updater.replaceable.map(\.id), ["shaper", "throttle"])
        XCTAssertEqual(world.updater.fixedComponents.map(\.id), ["certificate-pinning"])
        XCTAssertNil(world.updater.setupProblem)
        // Loading is local: nothing is fetched.
        XCTAssertTrue(world.transport.requests.isEmpty)
        XCTAssertEqual(world.updater.check, .never)
    }

    @MainActor
    func testCheckFetchesOnlyTheSignedIndexAndReportsUpdates() async throws {
        let world = World()
        try await Self.within(30, "load") { await world.updater.load() }
        world.transport.answer(world.source.indexURL, .success(Data(Self.indexJSON.utf8)))
        world.transport.answer(world.source.signatureURL, .success(Data("sig".utf8)))
        world.core.checkResult = .success(#"{"seq":2,"available":[{"id":"shaper","version":2,"newer":true,"size":5}]}"#)
        try await Self.within(30, "checkForUpdates") { await world.updater.checkForUpdates() }
        XCTAssertEqual(world.updater.check, .updates(1))
        XCTAssertEqual(world.updater.updates["shaper"]?.version, 2)
        XCTAssertNotNil(world.updater.lastChecked)
        XCTAssertEqual(Set(world.transport.requests.map(\.url)), [world.source.indexURL, world.source.signatureURL])
        XCTAssertEqual(world.transport.requests.first { $0.url == world.source.indexURL }?.maxBytes, 256 << 10)
        XCTAssertEqual(world.transport.requests.first { $0.url == world.source.signatureURL }?.maxBytes, 1 << 10)
        XCTAssertEqual(world.core.lastCheckedIndex, Data(Self.indexJSON.utf8))
        XCTAssertEqual(world.core.lastCheckedSignature, Data("sig".utf8))
    }

    @MainActor
    func testCheckSaysUpToDate() async throws {
        let world = World()
        world.transport.answer(world.source.indexURL, .success(Data(Self.indexJSON.utf8)))
        world.transport.answer(world.source.signatureURL, .success(Data("sig".utf8)))
        world.core.checkResult = .success(#"{"seq":1,"available":[{"id":"shaper","version":1,"newer":false}]}"#)
        try await Self.within(30, "checkForUpdates") { await world.updater.checkForUpdates() }
        XCTAssertEqual(world.updater.check, .upToDate)
        XCTAssertTrue(world.updater.updates.isEmpty)
    }

    @MainActor
    func testUnavailableSourceNamesTheHTTPStatus() async throws {
        let world = World()
        world.transport.answer(world.source.indexURL, .failure(ModuleFetchError.status(404)))
        world.transport.answer(world.source.signatureURL, .failure(ModuleFetchError.status(404)))
        try await Self.within(30, "checkForUpdates") { await world.updater.checkForUpdates() }
        XCTAssertEqual(world.updater.check, .unavailable("模块源暂不可用 · HTTP 404"))
        XCTAssertNotNil(world.updater.lastChecked)
        XCTAssertEqual(world.core.calls(named: "checkIndex"), 0)

        world.transport.answer(world.source.indexURL, .failure(ModuleFetchError.unreachable))
        try await Self.within(30, "checkForUpdates") { await world.updater.checkForUpdates() }
        XCTAssertEqual(world.updater.check, .unavailable("模块源暂不可用"))
    }

    @MainActor
    func testARejectedIndexOffersNothing() async throws {
        let world = World()
        world.transport.answer(world.source.indexURL, .success(Data(Self.indexJSON.utf8)))
        world.transport.answer(world.source.signatureURL, .success(Data("forged".utf8)))
        world.core.checkResult = .failure(ModuleCoreError("签名无效"))
        try await Self.within(30, "checkForUpdates") { await world.updater.checkForUpdates() }
        XCTAssertEqual(world.updater.check, .rejected("签名无效"))
        XCTAssertTrue(world.updater.updates.isEmpty)
        // Without a verified index there is nothing to download.
        try await Self.within(30, "downloadAndEvaluate") { await world.updater.downloadAndEvaluate("shaper") }
        XCTAssertEqual(world.transport.requests.count, 2)
    }

    @MainActor
    func testDownloadStagesEvaluatesAndShowsTheComparison() async throws {
        let world = try await World.withUpdate()
        let package = Data(repeating: 7, count: 5)
        let packageURL = try XCTUnwrap(world.source.packageURL(file: "packages/shaper-2.json"))
        world.transport.answer(packageURL, .success(package))
        world.core.evaluateResult = .success(Self.comparisonJSON(blocking: []))
        let core = world.core
        core.onStage = { core.listJSON = Self.listJSON(shaperActive: 1, staged: [2]) }
        // CI once lost this test's host after 831 s here: fail fast, naming the step, instead.
        try await Self.within(30, "download, stage and evaluate") { await world.updater.downloadAndEvaluate("shaper") }
        // Capped at the signed size.
        XCTAssertEqual(world.transport.requests.last?.url, packageURL)
        XCTAssertEqual(world.transport.requests.last?.maxBytes, 5)
        XCTAssertEqual(world.core.stagedPackage, package)
        XCTAssertEqual(world.core.stagedVersion, 2)
        XCTAssertEqual(world.updater.comparison(for: "shaper")?.candidate?.version, 2)
        XCTAssertEqual(world.updater.pendingCount, 1)
        XCTAssertNil(world.updater.activities["shaper"])
        XCTAssertNil(world.updater.failures["shaper"])
    }

    @MainActor
    func testARefusedPackageShowsTheCoresReason() async throws {
        let world = try await World.withUpdate()
        let packageURL = try XCTUnwrap(world.source.packageURL(file: "packages/shaper-2.json"))
        world.transport.answer(packageURL, .success(Data(repeating: 1, count: 5)))
        world.core.stageError = ModuleCoreError("SHA-256 与索引不符")
        try await Self.within(30, "downloadAndEvaluate") { await world.updater.downloadAndEvaluate("shaper") }
        XCTAssertEqual(world.updater.failures["shaper"], "SHA-256 与索引不符")
        XCTAssertNil(world.updater.comparison(for: "shaper"))
        XCTAssertEqual(world.core.calls(named: "evaluate"), 0)

        world.transport.answer(packageURL, .failure(ModuleFetchError.tooLarge))
        try await Self.within(30, "downloadAndEvaluate") { await world.updater.downloadAndEvaluate("shaper") }
        XCTAssertEqual(world.updater.failures["shaper"], "模块源返回的文件过大")
    }

    @MainActor
    func testActivationHandsTheExportToTheExtension() async throws {
        let world = try await World.withCandidate()
        let core = world.core
        core.onActivate = {
            core.listJSON = Self.listJSON(shaperActive: 2, staged: [])
            core.export = Data("blob-v2".utf8)
        }
        try await Self.within(30, "activate") { await world.updater.activate("shaper") }
        XCTAssertEqual(world.core.activated, ["shaper#2"])
        XCTAssertEqual(world.delivery.blobs, [Data("blob-v2".utf8)])
        XCTAssertNil(world.updater.comparison(for: "shaper"))
        XCTAssertNil(world.updater.updates["shaper"])
        XCTAssertEqual(world.updater.check, .upToDate)
        let applied = try XCTUnwrap(world.updater.applied)
        XCTAssertEqual(applied.kind, .activated)
        XCTAssertEqual(applied.version, 2)
        XCTAssertEqual(applied.detail, "下次连接生效")
        XCTAssertEqual(world.updater.modules.first?.versionChip, "已启用 v2")
    }

    @MainActor
    func testABlockedCandidateIsNeverActivated() async throws {
        let world = try await World.withCandidate(blocking: ["必需用例「regressed」未通过"])
        try await Self.within(30, "activate") { await world.updater.activate("shaper") }
        XCTAssertTrue(world.core.activated.isEmpty)
        XCTAssertTrue(world.delivery.blobs.isEmpty)
        XCTAssertNil(world.updater.applied)
    }

    // MARK: Cuven Sulfur: one tap 「更新」

    @MainActor
    func testUpdateEnablesOnlyWhenEverythingPasses() async throws {
        let world = try await World.withUpdate()
        let url = try XCTUnwrap(world.source.packageURL(file: "packages/shaper-2.json"))
        world.transport.answer(url, .success(Data(repeating: 2, count: 5)))
        world.core.evaluateResult = .success(Self.comparisonJSON(blocking: []))
        let core = world.core
        core.onStage = { core.listJSON = Self.listJSON(shaperActive: 1, staged: [2]) }
        core.onActivate = { core.listJSON = Self.listJSON(shaperActive: 2, staged: []) }
        try await Self.within(30, "update") { await world.updater.update("shaper") }
        XCTAssertEqual(world.core.orderedCalls.filter { ["stage", "evaluate", "activate"].contains($0) }.first, "stage")
        XCTAssertEqual(world.core.activated, ["shaper#2"])
        XCTAssertNil(world.updater.failures["shaper"])
        XCTAssertNil(world.updater.comparison(for: "shaper"))
        XCTAssertEqual(world.updater.applied?.kind, .activated)
        XCTAssertEqual(world.delivery.blobs.count, 1)
    }

    @MainActor
    func testAnUpdateThatFailsItsChecksKeepsTheCurrentVersion() async throws {
        let world = try await World.withUpdate()
        let url = try XCTUnwrap(world.source.packageURL(file: "packages/shaper-2.json"))
        world.transport.answer(url, .success(Data(repeating: 2, count: 5)))
        world.core.evaluateResult = .success(Self.comparisonJSON(blocking: ["必需用例「regressed」未通过"]))
        let core = world.core
        core.onStage = { core.listJSON = Self.listJSON(shaperActive: 1, staged: [2]) }
        try await Self.within(30, "update") { await world.updater.update("shaper") }
        XCTAssertTrue(world.core.activated.isEmpty)
        XCTAssertTrue(world.delivery.blobs.isEmpty)
        XCTAssertEqual(world.updater.failures["shaper"], "新版本未通过检测，继续使用当前版本")
        XCTAssertNil(world.updater.comparison(for: "shaper"))
        XCTAssertNil(world.updater.applied)
    }

    @MainActor
    func testARefusedPackageIsANotPassedUpdateButAnUnreachableSourceIsNot() async throws {
        let world = try await World.withUpdate()
        let url = try XCTUnwrap(world.source.packageURL(file: "packages/shaper-2.json"))
        world.transport.answer(url, .success(Data(repeating: 1, count: 5)))
        world.core.stageError = ModuleCoreError("签名无效")
        try await Self.within(30, "update") { await world.updater.update("shaper") }
        XCTAssertEqual(world.updater.failures["shaper"], ModuleUpdater.updateNotPassed)
        XCTAssertEqual(world.core.calls(named: "evaluate"), 0)
        XCTAssertTrue(world.core.activated.isEmpty)

        world.transport.answer(url, .failure(ModuleFetchError.tooLarge))
        try await Self.within(30, "update") { await world.updater.update("shaper") }
        XCTAssertEqual(world.updater.failures["shaper"], "模块源返回的文件过大")
    }

    func testTheSulfurRowDecodesAndHidesTheModulesItReplaces() throws {
        let json = """
        [{"id":"shaper","title":"报文大小整形表","kind":"model","builtinVersion":1,"activeVersion":1,"stagedVersions":[],"status":"builtin","notice":""},
         {"id":"sulfur","title":"Cuven Sulfur","kind":"model","notes":"识别可疑域名、发现限速。都在本机运行。","builtinVersion":1,"activeVersion":2,        "stagedVersions":[],"status":"active","notice":"","heads":[{"id":"names","job":"识别可疑域名","site":"app","module":"sulfur","version":2},        {"id":"throttle","job":"发现限速","site":"ext","module":"sulfur","version":2}],"supersedes":["domain-risk","throttle"]},
         {"id":"domain-risk","title":"域名风险模型","kind":"model","builtinVersion":1,"activeVersion":2,"stagedVersions":[],"status":"active","notice":"","supersededBy":"sulfur"},
         {"id":"exemption-guard","title":"例外网络防护名单","kind":"ruleset","builtinVersion":1,"activeVersion":2,"stagedVersions":[],"status":"active","notice":""},
         {"id":"throttle","title":"限速检测参数","kind":"params","builtinVersion":1,"activeVersion":1,"stagedVersions":[],"status":"builtin","notice":"","supersededBy":"sulfur"}]
        """
        let modules = try XCTUnwrap(ModuleJSON.decode([ModuleEntry].self, from: json))
        let sulfur = try XCTUnwrap(modules.first { $0.id == ModuleEntry.sulfurID })
        XCTAssertEqual(sulfur.heads.map(\.job), ["识别可疑域名", "发现限速"])
        XCTAssertEqual(sulfur.supersedes, ["domain-risk", "throttle"])
        XCTAssertEqual(sulfur.versionChip, "已启用 v2")
        XCTAssertEqual(modules[2].supersededBy, "sulfur")
        XCTAssertEqual(SulfurText.jobs(sulfur.heads), "识别可疑域名 · 发现限速")
        // An older core's rows have none of the new fields.
        XCTAssertTrue(modules[0].heads.isEmpty && modules[0].supersedes.isEmpty && modules[0].supersededBy.isEmpty)
    }

    @MainActor
    func testModelsShowsOtherModulesOnlyWhenSomethingNeedsDoing() async throws {
        let world = World()
        world.core.listJSON = """
        [{"id":"shaper","title":"报文大小整形表","kind":"model","builtinVersion":1,"activeVersion":1,"stagedVersions":[],"status":"builtin","notice":""},
         {"id":"sulfur","title":"Cuven Sulfur","kind":"model","builtinVersion":1,"activeVersion":1,"stagedVersions":[],"status":"builtin","notice":"",        "heads":[{"id":"names","job":"识别可疑域名"},{"id":"throttle","job":"发现限速"}],"supersedes":["domain-risk","throttle"]},
         {"id":"domain-risk","title":"域名风险模型","kind":"model","builtinVersion":1,"activeVersion":2,"stagedVersions":[],"status":"active","notice":""},
         {"id":"exemption-guard","title":"例外网络防护名单","kind":"ruleset","builtinVersion":1,"activeVersion":2,"stagedVersions":[],"status":"active","notice":""},
         {"id":"throttle","title":"限速检测参数","kind":"params","builtinVersion":1,"activeVersion":1,"stagedVersions":[],"status":"builtin","notice":""}]
        """
        try await Self.within(30, "load") { await world.updater.load() }
        XCTAssertEqual(world.updater.sulfur?.id, "sulfur")
        // The guard is on a downloaded version (撤销 applies); domain-risk is one Sulfur replaces.
        XCTAssertEqual(world.updater.modulesNeedingAttention.map(\.id), ["exemption-guard"])
        XCTAssertNil(world.updater.sulfurOffered)
    }

    func testSulfurWordsArePlainAndHonest() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(SulfurText.action(hasUpdate: false), "检查更新")
        XCTAssertEqual(SulfurText.action(hasUpdate: true), "更新")
        XCTAssertEqual(SulfurText.result(.never, offered: nil, lastChecked: nil), "轻点「检查更新」时才会联网")
        XCTAssertEqual(SulfurText.result(.updates(2), offered: 3, lastChecked: now, now: now), "有新版本 v3")
        XCTAssertTrue(SulfurText.result(.updates(1), offered: nil, lastChecked: now, now: now).hasPrefix("已是最新 · 今天"))
        XCTAssertEqual(SulfurText.result(.rejected("signature"), offered: nil, lastChecked: now), "更新来源未通过校验，继续使用当前版本")
        for text in [SulfurText.title, SulfurText.line, SulfurText.contentsTitle, SulfurText.historyTitle, SulfurText.privacy,
                     ModuleUpdater.updateNotPassed] {
            XCTAssertFalse(text.contains("神经网络"), text)
            XCTAssertFalse(text.contains("!") || text.contains("！"), text)
        }
    }

    @MainActor
    func testRollbackDeliversAndSaysSo() async throws {
        let world = World()
        world.core.listJSON = Self.listJSON(shaperActive: 2, staged: [])
        try await Self.within(30, "load") { await world.updater.load() }
        let core = world.core
        core.onRollback = { core.listJSON = Self.listJSON(shaperActive: 1, staged: []) }
        world.delivery.result = .deferred
        try await Self.within(30, "rollback") { await world.updater.rollback("shaper") }
        XCTAssertEqual(world.core.calls(named: "rollback"), 1)
        XCTAssertEqual(world.delivery.blobs.count, 1)
        let applied = try XCTUnwrap(world.updater.applied)
        XCTAssertEqual(applied.kind, .rolledBack)
        XCTAssertEqual(applied.version, 1)
        // No saved server yet: delivered later, so the change still waits for the next connection.
        XCTAssertEqual(applied.detail, "下次连接生效")
        world.updater.dismissApplied()
        XCTAssertNil(world.updater.applied)

        // Nothing to roll back on a built-in version.
        try await Self.within(30, "rollback") { await world.updater.rollback("shaper") }
        XCTAssertEqual(world.core.calls(named: "rollback"), 1)
    }

    /// The keychain refused the export: the toast says so, and the module stays marked until a
    /// later delivery (「重试」, or any other) lands.
    @MainActor
    func testAFailedDeliverySaysSoUntilOneLands() async throws {
        let world = try await World.withCandidate()
        world.delivery.result = .failed
        try await Self.within(30, "activate") { await world.updater.activate("shaper") }
        XCTAssertEqual(world.updater.applied?.detail, "还没有交给隧道扩展")
        XCTAssertEqual(world.updater.applied?.delivery, .failed)
        XCTAssertEqual(world.updater.undelivered, ["shaper"])
        try await Self.within(30, "syncExtension") { await world.updater.syncExtension() }
        XCTAssertEqual(world.updater.undelivered, ["shaper"], "still refused")
        world.delivery.result = .delivered
        try await Self.within(30, "syncExtension") { await world.updater.syncExtension() }
        XCTAssertTrue(world.updater.undelivered.isEmpty)
        XCTAssertEqual(world.delivery.blobs.count, 3)
    }

    /// At launch a delivery may be asked for before the registry is open; it waits for the open,
    /// so it never exports the core's built-ins over the extension's copy, and deliveries asked for
    /// together run one after another.
    @MainActor
    func testADeliveryWaitsForTheRegistry() async throws {
        let world = World()
        async let first = world.updater.syncExtension()
        async let second = world.updater.syncExtension()
        let results = await [first, second]
        XCTAssertEqual(results, [.delivered, .delivered])
        let order = world.core.orderedCalls.filter { $0 == "initialize" || $0 == "export" }
        XCTAssertEqual(order, ["initialize", "export", "export"])
        XCTAssertEqual(world.delivery.blobs.count, 2)
        XCTAssertTrue(world.updater.loaded)
    }

    @MainActor
    func testNotNowHidesTheCandidateForThisRun() async throws {
        let world = try await World.withCandidate()
        world.updater.dismiss("shaper")
        XCTAssertNil(world.updater.comparison(for: "shaper"))
        XCTAssertEqual(world.updater.pendingCount, 0)
        let evaluations = world.core.calls(named: "evaluate")
        try await Self.within(30, "refresh") { await world.updater.refresh() }
        XCTAssertNil(world.updater.comparison(for: "shaper"))
        XCTAssertEqual(world.core.calls(named: "evaluate"), evaluations)
        XCTAssertTrue(world.core.activated.isEmpty)
    }

    @MainActor
    func testAStagedVersionIsEvaluatedAgainWithoutDownloading() async throws {
        let world = try await World.withCandidate()
        world.updater.dismiss("shaper")
        let requests = world.transport.requests.count
        XCTAssertTrue(world.updater.isStaged("shaper", version: 2))
        try await Self.within(30, "downloadAndEvaluate") { await world.updater.downloadAndEvaluate("shaper") }
        XCTAssertEqual(world.transport.requests.count, requests)
        XCTAssertEqual(world.updater.comparison(for: "shaper")?.candidate?.version, 2)
    }

    @MainActor
    func testAStagedCandidateIsEvaluatedAgainAfterARelaunch() async throws {
        let world = World()
        world.core.listJSON = Self.listJSON(shaperActive: 1, staged: [2])
        world.core.evaluateResult = .success(Self.comparisonJSON(blocking: []))
        try await Self.within(30, "load") { await world.updater.load() }
        XCTAssertEqual(world.updater.comparison(for: "shaper")?.candidate?.version, 2)
        XCTAssertTrue(world.transport.requests.isEmpty)
    }

    @MainActor
    func testReviewEvaluatesAPendingVersionWithoutDownloading() async throws {
        let world = try await World.withCandidate()
        world.updater.dismiss("shaper")
        let requests = world.transport.requests.count
        try await Self.within(30, "review") { await world.updater.review("shaper", version: 2) }
        XCTAssertEqual(world.updater.comparison(for: "shaper")?.candidate?.version, 2)
        XCTAssertEqual(world.transport.requests.count, requests, "a staged version is never fetched again")
        // A version that is not staged is not evaluated.
        world.updater.dismiss("shaper")
        let evaluations = world.core.calls(named: "evaluate")
        try await Self.within(30, "review") { await world.updater.review("shaper", version: 3) }
        XCTAssertEqual(world.core.calls(named: "evaluate"), evaluations)
        XCTAssertNil(world.updater.comparison(for: "shaper"))
    }

    /// The 模型 card draws the core's comparison through the Panels CompareCard: the decoded
    /// comparison maps to exactly what the card decodes from the same JSON.
    func testTheComparisonMapsOntoTheCompareCard() throws {
        for blocking in [[], ["必需用例「fixed」未通过"]] {
            let json = Self.comparisonJSON(blocking: blocking)
            let comparison = try XCTUnwrap(ModuleJSON.decode(ModuleComparison.self, from: json))
            let card = CompareCardModel(comparison)
            XCTAssertEqual(card, CompareCardModel.decode(json))
            XCTAssertEqual(card.deltaText, "+25 分")
            XCTAssertEqual(card.count(.changed), 2)
            XCTAssertEqual(card.count(.failing), 2)
            XCTAssertEqual(card.blocking, blocking)
        }
        let liveOnly = #"{"id":"shaper","title":"神经网络流量整形模型","live":{"version":1,"label":"v1 · 使用中","passed":4,"total":4,"avgScore":1},"deltaPoints":0,"cases":[{"name":"a","input":"","required":true,"live":{"pass":true,"score":1,"output":""}}],"blocking":[]}"#
        let card = CompareCardModel(try XCTUnwrap(ModuleJSON.decode(ModuleComparison.self, from: liveOnly)))
        XCTAssertEqual(card, CompareCardModel.decode(liveOnly))
        XCTAssertNil(card.candidate)
        XCTAssertNil(card.deltaText, "one score card, no delta")
        XCTAssertEqual(card.cases.first?.change, .unchangedPass)
    }

    func testEventTagsAndTimes() throws {
        let staged = ModuleEvent(moduleID: "shaper", title: "神经网络流量整形模型", from: 1, to: 2, kind: .staged, at: nil)
        XCTAssertEqual(staged.tagText(pending: true), "待处理")
        XCTAssertEqual(staged.tagText(pending: false), "已下载")
        XCTAssertEqual(ModuleEvent(moduleID: "x", title: "", from: 1, to: 2, kind: .activated, at: nil).tagText(pending: false), "已启用")
        XCTAssertEqual(ModuleEvent(moduleID: "x", title: "", from: 2, to: 1, kind: .rolledBack, at: nil).tagText(pending: false), "已回退")
        XCTAssertEqual(ModuleEvent(moduleID: "x", title: "", from: 1, to: 2, kind: .refused, at: nil).tagText(pending: false), "已拒绝")
        XCTAssertEqual(ModuleEvent(moduleID: "x", title: "", from: 2, to: 1, kind: .fallback, at: nil).tagText(pending: false), "已回落")

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try XCTUnwrap(TimeZone(identifier: "Asia/Shanghai"))
        let now = try XCTUnwrap(calendar.date(from: DateComponents(year: 2026, month: 12, day: 2, hour: 15)))
        let today = try XCTUnwrap(calendar.date(from: DateComponents(year: 2026, month: 12, day: 2, hour: 12, minute: 48)))
        let earlier = try XCTUnwrap(calendar.date(from: DateComponents(year: 2026, month: 11, day: 30, hour: 9, minute: 5)))
        let lastYear = try XCTUnwrap(calendar.date(from: DateComponents(year: 2025, month: 1, day: 3, hour: 23, minute: 59)))
        XCTAssertEqual(ModuleText.time(today, now: now, calendar: calendar), "今天 12:48")
        XCTAssertEqual(ModuleText.time(earlier, now: now, calendar: calendar), "11月30日 09:05")
        XCTAssertEqual(ModuleText.time(lastYear, now: now, calendar: calendar), "2025年1月3日 23:59")
        let event = ModuleEvent(moduleID: "shaper", title: "", from: 1, to: 2, kind: .activated, at: today)
        XCTAssertEqual(ModuleText.meta(event, now: now, calendar: calendar), "v1 → v2 · 今天 12:48")
        XCTAssertEqual(ModuleText.meta(staged), "v1 → v2")
        XCTAssertEqual(ModuleText.symbol(.model), "brain")
        XCTAssertEqual(ModuleText.symbol(.params), "slider.horizontal.3")
    }

    @MainActor
    func testARegistryProblemIsShown() async throws {
        let world = World()
        world.core.initializeError = ModuleCoreError("模块状态无法读取，已恢复内置版本")
        try await Self.within(30, "load") { await world.updater.load() }
        XCTAssertEqual(world.updater.setupProblem, "模块状态无法读取，已恢复内置版本")
        // The registry still answers with its built-ins.
        XCTAssertFalse(world.updater.modules.isEmpty)
    }

    // MARK: Bounded waits

    /// Runs `operation` and fails the test, naming `step`, when it has not finished after `seconds`:
    /// a hang (a detached task that never runs, a continuation never resumed) then reads as a failure
    /// within seconds instead of a host killed after many minutes. Both sides run on the main actor,
    /// so the timer fires even when the cooperative pool is starved.
    @MainActor
    static func within(_ seconds: Double, _ step: String, _ operation: @escaping @MainActor () async -> Void) async throws {
        @MainActor final class Once {
            var continuation: CheckedContinuation<Bool, Never>?
            var work: Task<Void, Never>?
            var timer: Task<Void, Never>?
            /// Resumes the caller once; the side that lost is cancelled (the sleeper when the
            /// operation finished, the operation on a timeout), so neither outlives the test.
            func finish(_ value: Bool) {
                guard let continuation else { return }
                self.continuation = nil
                continuation.resume(returning: value)
                if value { timer?.cancel() } else { work?.cancel() }
            }
        }
        let once = Once()
        let finished = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            once.continuation = continuation
            once.work = Task { @MainActor in
                await operation()
                once.finish(true)
            }
            once.timer = Task { @MainActor in
                do {
                    try await Task.sleep(for: .seconds(seconds))
                } catch {
                    return
                }
                once.finish(false)
            }
        }
        guard finished else {
            XCTFail("\(step) did not finish within \(Int(seconds)) s")
            throw CancellationError()
        }
    }

    // MARK: Fakes

    @MainActor
    private final class World {
        let core = FakeCore()
        let transport = FakeTransport()
        let delivery = FakeDelivery()
        /// The seal is a no-op: the tests never touch a real folder (in the simulator /tmp is the
        /// host's), and `StorageProtection.seal` has tests of its own.
        lazy var updater = ModuleUpdater(core: core, transport: transport, delivery: delivery,
                                         directory: { URL(fileURLWithPath: "/tmp/modules-test") },
                                         seal: { _ in },
                                         now: { Date(timeIntervalSince1970: 1_800_000_000) })
        var source: ModuleSource { ModuleSource(core.sourceDefault())! }

        /// Loaded, checked, with v2 of the shaper offered.
        static func withUpdate() async throws -> World {
            let world = World()
            try await ModuleUpdaterTests.within(30, "load") { await world.updater.load() }
            world.transport.answer(world.source.indexURL, .success(Data(ModuleUpdaterTests.indexJSON.utf8)))
            world.transport.answer(world.source.signatureURL, .success(Data("sig".utf8)))
            world.core.checkResult = .success(#"{"seq":2,"available":[{"id":"shaper","version":2,"newer":true,"size":5}]}"#)
            try await ModuleUpdaterTests.within(30, "check for updates") { await world.updater.checkForUpdates() }
            return world
        }

        /// v2 of the shaper downloaded, staged and evaluated.
        static func withCandidate(blocking: [String] = []) async throws -> World {
            let world = try await withUpdate()
            let url = try XCTUnwrap(world.source.packageURL(file: "packages/shaper-2.json"))
            world.transport.answer(url, .success(Data(repeating: 2, count: 5)))
            world.core.evaluateResult = .success(ModuleUpdaterTests.comparisonJSON(blocking: blocking))
            let core = world.core
            core.onStage = { core.listJSON = ModuleUpdaterTests.listJSON(shaperActive: 1, staged: [2]) }
            try await ModuleUpdaterTests.within(30, "download, stage and evaluate") {
                await world.updater.downloadAndEvaluate("shaper")
            }
            XCTAssertNotNil(world.updater.comparison(for: "shaper"))
            return world
        }
    }

    private final class FakeCore: ModuleCore, @unchecked Sendable {
        private let lock = NSLock()
        private var _calls: [String] = []
        private var _listJSON = ModuleUpdaterTests.listJSON(shaperActive: 1, staged: [])
        /// Written by `onStage`/`onActivate` on the updater's detached task and read on the main actor:
        /// behind the lock.
        var listJSON: String {
            get { lock.lock(); defer { lock.unlock() }; return _listJSON }
            set { lock.lock(); _listJSON = newValue; lock.unlock() }
        }
        var historyJSON = "[]"
        var checkResult: Result<String, Error> = .success(#"{"seq":1,"available":[]}"#)
        var evaluateResult: Result<String, Error> = .failure(ModuleCoreError("没有候选"))
        var initializeError: Error?
        var stageError: Error?
        var export = Data("blob".utf8)
        var activated: [String] = []
        var stagedPackage: Data?
        var stagedVersion: Int64?
        var lastCheckedIndex: Data?
        var lastCheckedSignature: Data?
        var onStage: (@Sendable () -> Void)?
        var onActivate: (@Sendable () -> Void)?
        var onRollback: (@Sendable () -> Void)?

        var orderedCalls: [String] {
            lock.lock()
            defer { lock.unlock() }
            return _calls
        }

        func calls(named name: String) -> Int {
            lock.lock()
            defer { lock.unlock() }
            return _calls.filter { $0 == name }.count
        }

        private func note(_ name: String) {
            lock.lock()
            _calls.append(name)
            lock.unlock()
        }

        func initialize(directory: String) throws {
            note("initialize")
            if let initializeError { throw initializeError }
        }

        func list() -> String {
            note("list")
            return listJSON
        }

        func checkIndex(_ index: Data, signature: Data) throws -> String {
            note("checkIndex")
            lastCheckedIndex = index
            lastCheckedSignature = signature
            return try checkResult.get()
        }

        func stage(id: String, version: Int64, package: Data) throws {
            note("stage")
            if let stageError { throw stageError }
            stagedPackage = package
            stagedVersion = version
            onStage?()
        }

        func evaluate(id: String, version: Int64) throws -> String {
            note("evaluate")
            return try evaluateResult.get()
        }

        func activate(id: String, version: Int64) throws {
            note("activate")
            activated.append("\(id)#\(version)")
            onActivate?()
        }

        func rollback(id: String) throws {
            note("rollback")
            onRollback?()
        }

        func history() -> String { historyJSON }

        func exportForExtension() throws -> Data {
            note("export")
            return export
        }

        func sourceDefault() -> String { "https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/" }
    }

    private final class FakeTransport: ModuleTransport, @unchecked Sendable {
        struct Request: Equatable {
            let url: URL
            let maxBytes: Int
        }

        private let lock = NSLock()
        private var answers: [URL: Result<Data, Error>] = [:]
        private var _requests: [Request] = []

        var requests: [Request] {
            lock.lock()
            defer { lock.unlock() }
            return _requests
        }

        func answer(_ url: URL, _ result: Result<Data, Error>) {
            lock.lock()
            answers[url] = result
            lock.unlock()
        }

        func fetch(_ url: URL, maxBytes: Int) async throws -> Data {
            guard let answer = record(url, maxBytes: maxBytes) else { throw ModuleFetchError.unreachable }
            return try answer.get()
        }

        private func record(_ url: URL, maxBytes: Int) -> Result<Data, Error>? {
            lock.lock()
            defer { lock.unlock() }
            _requests.append(Request(url: url, maxBytes: maxBytes))
            return answers[url]
        }
    }

    private final class FakeDelivery: ModuleExtensionDelivery, @unchecked Sendable {
        private let lock = NSLock()
        private var _blobs: [Data] = []
        var result: ModuleDeliveryResult = .delivered

        var blobs: [Data] {
            lock.lock()
            defer { lock.unlock() }
            return _blobs
        }

        func deliver(_ blob: Data) async -> ModuleDeliveryResult {
            record(blob)
            return result
        }

        private func record(_ blob: Data) {
            lock.lock()
            _blobs.append(blob)
            lock.unlock()
        }
    }

    // MARK: Fixtures

    static func listJSON(shaperActive: Int, staged: [Int]) -> String {
        let status = shaperActive > 1 ? "active" : "builtin"
        return """
        [{"id":"shaper","title":"神经网络流量整形模型","kind":"model","group":"智能模块","notes":"实验性","builtinVersion":1,\
        "activeVersion":\(shaperActive),"stagedVersions":\(staged),"status":"\(status)","notice":""},
         {"id":"throttle","title":"限速检测参数","kind":"params","group":"智能模块","notes":"","builtinVersion":1,\
        "activeVersion":1,"stagedVersions":[],"status":"builtin","notice":"",\
        "params":[{"key":"suspectLoss","title":"可疑丢包率","value":2,"min":1,"max":10,"unit":"%"}]},
         {"id":"certificate-pinning","title":"证书固定","kind":"fixed","group":"传输加密","notes":"","builtinVersion":0,\
        "activeVersion":0,"stagedVersions":[],"status":"builtin","notice":""}]
        """
    }

    static func comparisonJSON(blocking: [String]) -> String {
        let blockingJSON = "[" + blocking.map { "\"\($0)\"" }.joined(separator: ",") + "]"
        return """
        {"id":"shaper","title":"神经网络流量整形模型",
         "live":{"version":1,"label":"v1 · 使用中","passed":2,"total":4,"avgScore":0.63},
         "candidate":{"version":2,"label":"v2 · 候选","passed":3,"total":4,"avgScore":0.8},
         "deltaPoints":25,
         "cases":[
          {"name":"fixed","input":"x","required":true,"live":{"pass":false,"score":0.4,"output":""},"candidate":{"pass":true,"score":0.9,"output":""},"change":"fixed"},
          {"name":"regressed","input":"x","required":false,"live":{"pass":true,"score":0.9,"output":""},"candidate":{"pass":false,"score":0.3,"output":""},"change":"regressed"},
          {"name":"still passing","input":"x","required":false,"live":{"pass":true,"score":1,"output":""},"candidate":{"pass":true,"score":1,"output":""},"change":"unchanged-pass"},
          {"name":"still failing","input":"x","required":false,"live":{"pass":false,"score":0.1,"output":""},"candidate":{"pass":false,"score":0.2,"output":""},"change":"unchanged-fail"}],
         "blocking":\(blockingJSON)}
        """
    }

    static let historyJSON = """
    [{"id":"shaper","title":"神经网络流量整形模型","from":2,"to":3,"kind":"staged","at":"2026-12-02T12:50:00Z"},
     {"id":"shaper","title":"神经网络流量整形模型","from":1,"to":2,"kind":"activated","at":"2026-12-02T12:48:00Z"},
     {"id":"shaper","title":"神经网络流量整形模型","from":1,"to":2,"kind":"staged","at":"2026-12-02T12:47:00Z"},
     {"id":"throttle","title":"限速检测参数","from":1,"to":2,"kind":"refused","at":"2026-12-01T09:00:00.5Z"},
     {"id":"shaper","title":"神经网络流量整形模型","from":2,"to":1,"kind":"activated","at":"2026-11-30T09:00:00Z"}]
    """

    static let indexJSON = """
    {"v":1,"seq":2,"issued":"2026-12-02T00:00:00Z","expires":"2027-12-02T00:00:00Z","modules":[
     {"id":"shaper","version":1,"title":"神经网络流量整形模型","kind":"model","notes":"","file":"packages/shaper-1.json","size":5,"sha256":"00","minCore":1,"cases":3,"requiredCases":1},
     {"id":"shaper","version":2,"title":"神经网络流量整形模型","kind":"model","notes":"","file":"packages/shaper-2.json","size":5,"sha256":"00","minCore":1,"cases":3,"requiredCases":1}]}
    """
}
