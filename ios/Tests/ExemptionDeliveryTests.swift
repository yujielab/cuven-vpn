import Foundation
import XCTest
@testable import Cuven

/// What the app does when a 例外网络 change cannot be sent to the running extension (for example
/// because the signature refuses messages, 诊断 rule 2): a change that lets less traffic leave
/// directly restarts an always-on tunnel from the saved configuration; otherwise the pages say the
/// tunnel keeps the old rules until the next connection.
final class ExemptionDeliveryTests: XCTestCase {
    private let bank = ExemptionRule(domain: "bank.example", exact: false)
    private let bankApp = ExemptionRule(domain: "app.bank.example", exact: false)
    private let bankOnly = ExemptionRule(domain: "bank.example", exact: true)
    private let shop = ExemptionRule(domain: "shop.example", exact: false)

    private func settings(_ rules: [ExemptionRule], enabled: Bool = true) -> ExemptionSettings {
        ExemptionSettings(enabled: enabled, rules: rules, revision: 1)
    }

    func testRuleInclusion() {
        XCTAssertTrue(bank.includes(bank))
        XCTAssertTrue(bank.includes(bankApp))
        XCTAssertTrue(bank.includes(bankOnly))
        XCTAssertFalse(bankApp.includes(bank))
        // An exact rule covers only its own name.
        XCTAssertTrue(bankOnly.includes(bankOnly))
        XCTAssertFalse(bankOnly.includes(bank))
        XCTAssertFalse(bankOnly.includes(ExemptionRule(domain: "app.bank.example", exact: true)))
        XCTAssertFalse(bank.includes(ExemptionRule(domain: "notbank.example", exact: true)))
    }

    func testWhatNarrows() {
        func narrows(_ old: ExemptionSettings, _ new: ExemptionSettings) -> Bool {
            ExemptionDelivery.narrows(from: old, to: new)
        }
        // Removing a rule, or the last one.
        XCTAssertTrue(narrows(settings([bank, shop]), settings([shop])))
        XCTAssertTrue(narrows(settings([bank]), settings([])))
        // Turning the switch off while rules are in effect.
        XCTAssertTrue(narrows(settings([bank]), settings([bank], enabled: false)))
        // Editing a rule down to fewer names, or to another domain.
        XCTAssertTrue(narrows(settings([bank]), settings([bankOnly])))
        XCTAssertTrue(narrows(settings([bank]), settings([bankApp])))
        XCTAssertTrue(narrows(settings([bank]), settings([shop])))
        // Adding, widening, merging into a broader rule, or turning the switch on never narrow.
        XCTAssertFalse(narrows(settings([bank]), settings([bank, shop])))
        XCTAssertFalse(narrows(settings([bankOnly]), settings([bank])))
        XCTAssertFalse(narrows(settings([bankApp, shop]), settings([bank, shop])))
        XCTAssertFalse(narrows(settings([bank], enabled: false), settings([bank])))
        XCTAssertFalse(narrows(settings([bank], enabled: false), settings([])))
        XCTAssertFalse(narrows(settings([]), settings([bank])))
    }

    func testFallbackWhenTheMessageFails() {
        func fallback(_ narrows: Bool, _ alwaysOn: Bool, _ connected: Bool) -> ExemptionDelivery.Fallback {
            ExemptionDelivery.fallback(narrows: narrows, alwaysOn: alwaysOn, connected: connected)
        }
        // A removed rule must stop connecting directly: under 始终开启 the tunnel restarts with it,
        // also while it is still reconnecting.
        XCTAssertEqual(fallback(true, true, true), .restart)
        XCTAssertEqual(fallback(true, true, false), .restart)
        // Without 始终开启 a restart would let traffic out meanwhile, so the pages say it waits.
        XCTAssertEqual(fallback(true, false, true), .notice)
        // An added rule can wait for the next connection.
        XCTAssertEqual(fallback(false, true, true), .notice)
        XCTAssertEqual(fallback(false, false, true), .notice)
        // While connecting or reconnecting, the send that follows `.connected` tries again first.
        XCTAssertEqual(fallback(false, true, false), .retryWhenConnected)
        XCTAssertEqual(fallback(true, false, false), .retryWhenConnected)
    }

    func testWhatAffectsTheRunningTunnel() {
        func affects(_ previous: ExemptionSettings, _ next: ExemptionSettings, allowed: Bool = true) -> Bool {
            ExemptionDelivery.affectsTunnel(from: previous, to: next, allowed: allowed)
        }
        XCTAssertTrue(affects(settings([bank]), settings([])))
        XCTAssertTrue(affects(settings([]), settings([bank])))
        XCTAssertTrue(affects(settings([bank]), settings([bank], enabled: false)))
        // With the switch off before and after, rules are edited but nothing runs with them.
        XCTAssertFalse(affects(settings([bank], enabled: false), settings([shop], enabled: false)))
        XCTAssertFalse(affects(settings([]), settings([], enabled: false)))
        // In 高安全模式 rules are dormant whatever they say.
        XCTAssertFalse(affects(settings([bank]), settings([]), allowed: false))
    }

    func testRulesFooter() {
        func footer(_ unavailable: Bool, _ running: Bool, _ inEffect: Bool, _ alwaysOn: Bool) -> ExemptionDelivery.Footer {
            ExemptionDelivery.footer(liveUnavailable: unavailable, tunnelRunning: running, rulesInEffect: inEffect,
                                     alwaysOn: alwaysOn)
        }
        XCTAssertEqual(footer(false, true, true, true), .live)
        // Nothing runs, or nothing a change could alter: the ordinary text.
        XCTAssertEqual(footer(true, false, true, true), .live)
        XCTAssertEqual(footer(true, true, false, true), .live)
        XCTAssertEqual(footer(true, true, true, true), .restartOnNarrowing)
        XCTAssertEqual(footer(true, true, true, false), .nextConnection)
    }

    // MARK: 删除配置和密钥 clears the extension's own copies (ExtensionErasure)

    func testANewGenerationClearsOnce() {
        XCTAssertTrue(ExtensionErasure.clears(generation: "B", recorded: ["A"]), "a new configuration")
        XCTAssertTrue(ExtensionErasure.clears(generation: "A", recorded: []), "the first start of this build")
        XCTAssertFalse(ExtensionErasure.clears(generation: "A", recorded: ["A"]), "the same configuration")
        XCTAssertFalse(ExtensionErasure.clears(generation: "A", recorded: ["A", "B"]), "a configuration seen before")
        XCTAssertFalse(ExtensionErasure.clears(generation: nil, recorded: ["A"]), "a configuration from an older app")
        XCTAssertFalse(ExtensionErasure.clears(generation: "", recorded: ["A"]))
        XCTAssertNotEqual(ExtensionErasure.makeGeneration(), ExtensionErasure.makeGeneration())
    }

    func testErasureClearsTheUserDataOnceAndKeepsTheModuleFloor() throws {
        let suite = "ExtensionErasureTests"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        func fill() {
            ExemptionSettingsStore(defaults: defaults).save(
                ExemptionSettings(enabled: true, rules: [ExemptionRule(domain: "example.com", exact: false)], revision: 3))
            NotificationPreferencesStore(defaults: defaults).save(NotificationPreferences())
            _ = TerminalNoticeGate(defaults: defaults).admit(key: "startFailed.credential", interval: 60)
            AlertBudgetStore(defaults: defaults).save([Date().timeIntervalSince1970])
            defaults.set(["cuvenWG": [1.0, 0.0]], forKey: LegacyTransportOutcomes.storageKey)
        }
        fill()
        defaults.set(7, forKey: ModuleSeqFloor.key)
        defaults.set("A", forKey: ExtensionErasure.generationStorageKey)
        for key in ExtensionErasure.clearedKeys { XCTAssertNotNil(defaults.object(forKey: key), key) }

        XCTAssertFalse(ExtensionErasure.apply(generation: "A", defaults: defaults, readable: { true }),
                       "same configuration: nothing")
        // Before the first unlock nothing is decided, cleared or recorded.
        XCTAssertFalse(ExtensionErasure.apply(generation: "B", defaults: defaults, readable: { false }))
        for key in ExtensionErasure.clearedKeys { XCTAssertNotNil(defaults.object(forKey: key), key) }
        XCTAssertEqual(ExtensionErasure.recorded(in: defaults), ["A"], "a single string (an earlier build) reads as one")
        for key in ExtensionErasure.clearedKeys { XCTAssertNotNil(defaults.object(forKey: key), key) }

        XCTAssertTrue(ExtensionErasure.apply(generation: "B", defaults: defaults, readable: { true }))
        for key in ExtensionErasure.clearedKeys { XCTAssertNil(defaults.object(forKey: key), key) }
        XCTAssertEqual(defaults.integer(forKey: ModuleSeqFloor.key), 7, "the rollback floor is not user data")
        XCTAssertEqual(ExtensionErasure.recorded(in: defaults), ["A", "B"])

        // A start that then fails and is retried does not clear again (the notice limits hold), nor does
        // switching back and forth between two configurations that both start.
        fill()
        XCTAssertFalse(ExtensionErasure.apply(generation: "B", defaults: defaults, readable: { true }))
        XCTAssertFalse(ExtensionErasure.apply(generation: "A", defaults: defaults, readable: { true }))
        XCTAssertFalse(ExtensionErasure.apply(generation: "B", defaults: defaults, readable: { true }))
        XCTAssertNotNil(defaults.object(forKey: TerminalNoticeGate.storageKey))
        XCTAssertNotNil(defaults.object(forKey: AlertBudgetStore.storageKey))
        // At most 4 are remembered, least recently started dropped first: A in daily use survives a fifth.
        XCTAssertEqual(ExtensionErasure.recorded(in: defaults), ["A", "B"])
        for generation in ["C", "D"] {
            XCTAssertTrue(ExtensionErasure.apply(generation: generation, defaults: defaults, readable: { true }))
        }
        XCTAssertFalse(ExtensionErasure.apply(generation: "A", defaults: defaults, readable: { true }))
        XCTAssertEqual(ExtensionErasure.recorded(in: defaults), ["B", "C", "D", "A"], "a start moves A last")
        XCTAssertTrue(ExtensionErasure.apply(generation: "E", defaults: defaults, readable: { true }))
        XCTAssertEqual(ExtensionErasure.recorded(in: defaults), ["C", "D", "A", "E"], "B, the least recent, goes")
        fill()
        XCTAssertFalse(ExtensionErasure.apply(generation: "A", defaults: defaults, readable: { true }),
                       "A, in daily use, does not clear again")
        XCTAssertNotNil(defaults.object(forKey: AlertBudgetStore.storageKey))

        // Every tunnel-side preference is cleared, the floor, or the generation record.
        let tunnelKeys = StorageManifest.defaults.filter { $0.site != .app }.map(\.name)
        XCTAssertEqual(Set(tunnelKeys), Set(ExtensionErasure.clearedKeys + [ModuleSeqFloor.key,
                                                                             ExtensionErasure.generationStorageKey]))
    }

    /// The configuration generation never leaves the device and serves only the one-time clear (lead's
    /// storage approval): only the code that makes it (VPNController.writeConfiguration), reads it at
    /// the start (PacketTunnelProvider.startTunnel), decides (ExtensionErasure) and declares it
    /// (StorageManifest) names it, so no statistics reply, 统计中转, 复制诊断信息, copy or 对比测试 result
    /// can carry it. 本机保存的内容 reads configuration key names, never values.
    func testGenerationIsReadOnlyByTheErasure() throws {
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: root.appendingPathComponent("ios/Shared").path) {
            guard root.pathComponents.count > 1 else { throw XCTSkip("sources not found") }
            root.deleteLastPathComponent()
        }
        let needles = ["generationKey", "generationStorageKey", "\"Generation\"", "\"ConfigurationGeneration\""]
        var uses: [String: Int] = [:]
        for folder in ["ios/App", "ios/Shared", "ios/Tunnel"] {
            let base = root.appendingPathComponent(folder)
            let files = FileManager.default.enumerator(at: base, includingPropertiesForKeys: nil)?
                .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" } ?? []
            for file in files {
                let text = try String(contentsOf: file, encoding: .utf8)
                let count = text.components(separatedBy: "\n").filter { line in needles.contains { line.contains($0) } }.count
                if count > 0 { uses[file.lastPathComponent, default: 0] += count }
            }
        }
        XCTAssertEqual(Set(uses.keys), ["ExemptionSettings.swift", "StorageManifest.swift", "VPNController.swift",
                                        "PacketTunnelProvider.swift"])
        XCTAssertEqual(uses["VPNController.swift"], 2, "written once, in writeConfiguration, from the previous value")
        XCTAssertEqual(uses["PacketTunnelProvider.swift"], 1, "read once, at the start, for ExtensionErasure")
    }
}
