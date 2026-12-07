import XCTest
@testable import Cuven

/// 对比测试's record between launches: only the feature id as text, restored for a catalogued
/// comparable feature, removed by 结束对比 and with the configuration.
@MainActor
final class ComparisonRecordTests: XCTestCase {
    final class MemoryStore: ComparisonStoring {
        var data: Data?
        let keys = MemoryDayKeys()
        func load() -> Data? { data }
        func save(_ data: Data) { self.data = data }
        func remove() { data = nil }
    }

    private static let feature = ExperimentalCatalog.decode("""
    [{"id":"hop","title":"端点跳跃","detail":"一行","info":"说明。","memory":"内存。","section":"连接",\
    "requires":[],"relayBit":7,"failsClosed":false,"comparable":true,"profile":false}]
    """)[0]

    private var clock = Date(timeIntervalSinceReferenceDate: 800_000_000)

    private func recorder(_ store: MemoryStore, catalogue: [ExperimentalFeature]? = nil) -> ComparisonRecorder {
        let recorder = ComparisonRecorder(store: store, dayKeys: store.keys, catalogue: catalogue ?? [Self.feature])
        recorder.now = { [unowned self] in self.clock }
        return recorder
    }

    private func profile(obfuscation: ObfuscationLevel = .balanced, alwaysOn: Bool = false) throws -> VPNProfile {
        try VPNProfile(host: "203.0.113.1", transport: .hy2, alwaysOn: alwaysOn, obfuscationLevel: obfuscation)
    }

    /// Runs a few connections and returns the store.
    private func played() throws -> MemoryStore {
        let store = MemoryStore()
        let first = recorder(store)
        let saved = try profile()
        first.begin(Self.feature, saved: saved)
        for _ in 0..<3 {
            _ = first.experimentsForAppStart(saved: saved)
            first.connected(since: clock)
            first.observe(relayMbps: 42.5)
            first.ended(requestedByApp: false)
            clock += ComparisonRun.minimumArmInterval
        }
        return store
    }

    func testTheRecordHoldsNoDateOrText() throws {
        let store = try played()
        let object = try JSONSerialization.jsonObject(with: XCTUnwrap(store.data))
        var strings: [String] = [], numbers: [Double] = []
        func walk(_ value: Any) {
            switch value {
            case let text as String: strings.append(text)
            case let list as [Any]: list.forEach(walk)
            case let map as [String: Any]: map.values.forEach(walk)
            case let number as NSNumber: numbers.append(number.doubleValue)
            default: break
            }
        }
        walk(object)
        // The only text: the feature id and the opaque day tokens (64 hex digits each).
        XCTAssertEqual(strings.filter { $0 != "hop" }.count, 2)
        for token in strings where token != "hop" {
            XCTAssertEqual(token.count, 64)
            XCTAssertTrue(token.allSatisfy(\.isHexDigit))
        }
        // No number that encodes the date: not the day ordinal, a reference-date or a Unix time.
        let day = Double(ComparisonRun.day(of: clock))
        for number in numbers {
            XCTAssertNotEqual(number, day, "a day number is stored")
            XCTAssertLessThan(abs(number), 100_000, "a timestamp-sized number is stored: \(number)")
        }
        let tally = try XCTUnwrap((object as? [String: Any])?["a"] as? [String: Any])
        XCTAssertEqual(Set(tally.keys), ["periods", "connections", "failures", "drops", "handshakeMillis",
                                          "tcpSwitches", "relayMbps", "dayCount", "lastDay"])
    }

    func testDayTokensNeedTheKey() throws {
        let store = try played()
        store.keys.key = nil
        XCTAssertNil(recorder(store).run, "without its key a record cannot tell days apart: it is removed")
        XCTAssertNil(store.data)
    }

    func testARelaunchRestoresTheTable() throws {
        let store = try played()
        let before = recorder(store).run
        let restored = try XCTUnwrap(recorder(store).run)
        XCTAssertEqual(restored.record, before?.record)
        XCTAssertEqual(restored.tally(.a).drops + restored.tally(.b).drops, 3)
        XCTAssertEqual(restored.featureTitle, "端点跳跃", "the title comes from the catalogue, not the file")
        XCTAssertEqual(restored.nextArm(at: clock), restored.arm, "the arm waits 10 minutes after a relaunch")
    }

    func testARecordForAnUnknownOrMalformedFeatureIsRemoved() throws {
        let store = try played()
        XCTAssertFalse(recorder(store).droppedRun, "a run of a candidate is restored")
        let dropped = recorder(store, catalogue: [])
        XCTAssertNil(store.data)
        XCTAssertTrue(dropped.droppedRun, "the page says a run was removed (its feature is no longer a candidate)")
        store.data = Data("{".utf8)
        let malformed = recorder(store)
        XCTAssertNil(malformed.run)
        XCTAssertNil(store.data)
        XCTAssertFalse(malformed.droppedRun, "a malformed file names no feature")
    }

    func testRelaunchAdoptsOnlyTheLoadedConfiguration() throws {
        let store = try played()
        let other = recorder(store)
        // Before load() read a configuration, another one is saved (a new code after the VPN was
        // removed in iOS Settings): the run pauses and offers no arm.
        other.configurationSaved(try profile(obfuscation: .strong))
        XCTAssertTrue(other.paused)
        XCTAssertNil(other.experimentsForAppStart(saved: try profile(obfuscation: .strong)))

        let gone = try played()
        recorder(gone).adoptLoaded(nil)
        XCTAssertNil(gone.data, "no configuration at launch ends the run")
        XCTAssertNil(gone.keys.key)
    }

    func testRelaunchAdoptsTheConfigurationThenPausesOnAChange() throws {
        let store = try played()
        let relaunched = recorder(store)
        relaunched.adoptLoaded(try profile())
        relaunched.configurationSaved(try profile())
        XCTAssertFalse(relaunched.paused)
        relaunched.configurationSaved(try profile(alwaysOn: true))
        XCTAssertFalse(relaunched.paused, "始终开启 decides when iOS connects, not how")
        relaunched.configurationSaved(try profile(obfuscation: .strong))
        XCTAssertTrue(relaunched.paused)
        XCTAssertTrue(recorder(store).paused, "the pause is kept")
    }

    func testClearAndDeletedConfigurationRemoveTheRecord() throws {
        let store = try played()
        recorder(store).clear()
        XCTAssertNil(store.data)
        XCTAssertNil(store.keys.key, "the day key goes with the run")
        let again = try played()
        recorder(again).configurationSaved(nil)
        XCTAssertNil(again.data)
    }
}

/// An in-memory day-token key.
final class MemoryDayKeys: ComparisonDayKeyStoring {
    var key: Data?
    func load() -> Data? { key }
    func create() -> Data? {
        key = ComparisonRecorder.randomKey()
        return key
    }
    func remove() { key = nil }
}
