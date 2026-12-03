import XCTest
@testable import Cuven

/// 报文大小整形's 诊断 lines and the extension's module seq floor.
final class LengthMeterTests: XCTestCase {
    func testMeterLine() {
        var reading = LengthMeterReading(n: 9_999, wireLow: 1.74, wireHigh: 1.81, defaultLow: 1.4, defaultHigh: 1.4,
                                         shown: false)
        XCTAssertEqual(LengthMeterText.line(reading), "统计中（已计 9999 个封装）")
        reading.n = 20_000
        XCTAssertEqual(LengthMeterText.line(reading), "统计中（已计 20000 个封装）", "the core decides when it is shown")
        reading.shown = true
        XCTAssertEqual(LengthMeterText.line(reading), "本次连接：长度不确定性 1.7–1.8 比特（默认填充 1.4）· 12 级长度")
        reading.wireHigh = .nan
        XCTAssertEqual(LengthMeterText.line(reading), "本次连接：长度不确定性 1.7–– 比特（默认填充 1.4）· 12 级长度")
    }

    func testDecodesTheMeterAndChannel() throws {
        let reading = try JSONDecoder().decode(LengthMeterReading.self, from: Data(
            #"{"n":12000,"wireLow":1.7,"wireHigh":1.8,"defaultLow":1.4,"defaultHigh":1.41,"shown":true}"#.utf8))
        XCTAssertTrue(reading.shown)
        let channel = try JSONDecoder().decode(ShaperChannelStatus.self, from: Data(
            #"{"version":"内置 v2 · 1721a449","budgetEmpty":3,"model":"builtin"}"#.utf8))
        XCTAssertEqual(LengthMeterText.channel(channel), "整形表：内置 v2 · 1721a449 · 预算用尽 3 次")
        XCTAssertEqual(LengthMeterText.channel(ShaperChannelStatus(version: "模块 v2 · ab", budgetEmpty: 0, model: "module")),
                       "整形表：模块 v2 · ab")
        XCTAssertTrue(LengthMeterText.visible(model: "builtin"))
        XCTAssertFalse(LengthMeterText.visible(model: ""), "no rows before start, after a failed start or without the shaper")
    }

    func testSeqFloorNeverGoesDown() throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: "cuven.test.\(UUID().uuidString)"))
        let floor = ModuleSeqFloor(defaults: defaults)
        XCTAssertEqual(floor.value, 0)
        floor.store(7)
        floor.store(3)
        XCTAssertEqual(floor.value, 7)
        floor.clear()
        XCTAssertEqual(floor.value, 0)
        XCTAssertEqual(StorageManifest.defaultsKey(named: ModuleSeqFloor.key)?.site, .tunnel)
    }
}
