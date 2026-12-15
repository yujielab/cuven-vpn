import Foundation
import XCTest
@testable import Cuven

/// 诊断 › 扩展资源 (ROADMAP16 W1, §1.7): which figures the page shows, their format and marks, where
/// they come from, and the 拷贝 text. Logic only; no UI.
final class ExtensionResourcesTests: XCTestCase {
    private typealias Memory = TunnelStatsSnapshot.Memory

    private static let mib: Int64 = 1 << 20

    private func snapshot(memory: Memory?) throws -> TunnelStatsSnapshot {
        let json = #"""
        {"v":1,"session":"S","t":1000,"phase":"connected","phaseSeconds":5,"transport":"cuvenWG",
         "carrier":"https3","reconnects":0,"transportSwitches":0,
         "up":{"payload":1,"packets":1},"down":{"payload":1,"packets":1},
         "protection":{"alwaysOn":true,"includeAllNetworks":true,"systemServices":true,"blockLAN":true,
           "strictInbound":true,"dns":"https","postQuantum":"negotiated","ipv4":"tunneled","ipv6":"tunneled"}}
        """#
        var s = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: Data(json.utf8))
        s.memory = memory
        return s
    }

    func testMiBHasOneDecimalAndNeverShowsZeroForMissing() {
        XCTAssertEqual(ExtensionResources.mib(nil), "—")
        XCTAssertEqual(ExtensionResources.mib(-1), "—")
        XCTAssertEqual(ExtensionResources.mib(0), "0.0 MiB")
        XCTAssertEqual(ExtensionResources.mib(21 * Self.mib), "21.0 MiB")
        XCTAssertEqual(ExtensionResources.mib(21 * Self.mib + Self.mib / 2), "21.5 MiB")
        // Rounded to the nearest tenth: 0.04 MiB down, 0.05 MiB up.
        XCTAssertEqual(ExtensionResources.mib(Self.mib * 4 / 100), "0.0 MiB")
        XCTAssertEqual(ExtensionResources.mib(Self.mib * 5 / 100 + 1), "0.1 MiB")
        XCTAssertEqual(ExtensionResources.mib(40 * Self.mib), "40.0 MiB")
        XCTAssertEqual(ExtensionResources.mib(Int64.max), "—")
    }

    func testMarksFollowTheLedgerCeilings() {
        XCTAssertEqual(Memory.footprintCeiling, 40 * Self.mib)
        XCTAssertEqual(Memory.goHeapCeiling, 24 * Self.mib)
        XCTAssertEqual(ExtensionResources.mark(40 * Self.mib, ceiling: Memory.footprintCeiling), .pass)
        XCTAssertEqual(ExtensionResources.mark(40 * Self.mib + 1, ceiling: Memory.footprintCeiling), .warn)
        XCTAssertNil(ExtensionResources.mark(nil, ceiling: Memory.footprintCeiling))
        XCTAssertTrue(ExtensionResources.withinCeilings(Memory(footprint: nil, peak: nil, available: nil, goHeap: nil)))
        XCTAssertFalse(ExtensionResources.withinCeilings(
            Memory(footprint: 10 * Self.mib, peak: nil, available: nil, goHeap: 25 * Self.mib)))
    }

    func testRowsShowEveryFigureWithTheBudgetMarks() throws {
        let memory = Memory(footprint: 21 * Self.mib, peak: 26 * Self.mib, available: 29 * Self.mib, goHeap: 9 * Self.mib)
        let resources = ExtensionResources.make(connected: true, reply: .snapshot(try snapshot(memory: memory)),
                                                monitor: nil, refused: false, now: Date())
        XCTAssertEqual(resources.reading, .figures(memory))
        XCTAssertEqual(resources.source, .message)
        XCTAssertEqual(resources.headline, "内存在预算内")
        XCTAssertEqual(resources.rows.map(\.key), ["内存占用", "峰值（本次扩展进程）", "距系统上限", "系统上限（推算）", "Go 堆（存活）",
                                                  "Go 垃圾回收", "CPU 时间", "空闲时发出的包"])
        XCTAssertEqual(resources.rows.map(\.shownValue), ["✓ 21.0 MiB", "26.0 MiB", "29.0 MiB", "50.0 MiB", "✓ 9.0 MiB",
                                                         "—", "—", "—"])

        let over = Memory(footprint: 41 * Self.mib, peak: nil, available: nil, goHeap: nil)
        let heavy = ExtensionResources.make(connected: true, reply: .snapshot(try snapshot(memory: over)),
                                            monitor: nil, refused: false, now: Date())
        XCTAssertEqual(heavy.headline, "内存超出预算")
        // Not reported: 「—」 and no mark, and no derived limit.
        XCTAssertEqual(heavy.rows.map(\.shownValue), ["⚠ 41.0 MiB", "—", "—", "—", "—", "—", "—"])
        XCTAssertEqual(heavy.rows.first { $0.key == "距系统上限" }?.footnote, "系统没有给出上限")
    }

    func testWhereTheFiguresComeFrom() throws {
        let now = Date(timeIntervalSince1970: 1_000_000)
        let earlier = now.addingTimeInterval(-30)
        let memory = Memory(footprint: 20 * Self.mib, peak: nil, available: nil, goHeap: nil)
        let monitor = (snapshot: try snapshot(memory: memory), at: earlier)

        // Not connected: nothing to ask, whatever 监控 still holds.
        let down = ExtensionResources.make(connected: false, reply: nil, monitor: monitor, refused: false, now: now)
        XCTAssertEqual(down.reading, .notConnected)
        XCTAssertEqual(down.headline, "连接后显示")
        XCTAssertTrue(down.rows.isEmpty)

        // The page's own reply wins.
        let own = Memory(footprint: 22 * Self.mib, peak: nil, available: nil, goHeap: nil)
        let direct = ExtensionResources.make(connected: true, reply: .snapshot(try snapshot(memory: own)),
                                             monitor: monitor, refused: false, now: now)
        XCTAssertEqual(direct.reading, .figures(own))
        XCTAssertEqual(direct.readAt, now)

        // Refused messages: 监控's last snapshot (through the 统计中转), with its own time.
        let relayed = ExtensionResources.make(connected: true, reply: .failure(.noReply), monitor: monitor,
                                              refused: true, now: now)
        XCTAssertEqual(relayed.reading, .figures(memory))
        XCTAssertEqual(relayed.source, .monitor)
        XCTAssertEqual(relayed.readAt, earlier)
        XCTAssertTrue(relayed.detail.contains("来自「连接详情」"))

        // Nothing at all: say why, and point to 监控 when the signature refuses messages.
        let refused = ExtensionResources.make(connected: true, reply: .failure(.noReply), monitor: nil,
                                              refused: true, now: now)
        XCTAssertEqual(refused.reading, .unreadable(.noReply, refused: true))
        XCTAssertEqual(refused.headline, "打开「连接详情」后可见")
        let slow = ExtensionResources.make(connected: true, reply: .failure(.timedOut), monitor: nil,
                                           refused: false, now: now)
        XCTAssertEqual(slow.headline, "暂时读不到隧道扩展的数据")
        XCTAssertEqual(slow.detail, "隧道扩展回复超时")

        // An extension from before this version answers without memory.
        let old = ExtensionResources.make(connected: true, reply: .snapshot(try snapshot(memory: nil)), monitor: nil,
                                          refused: false, now: now)
        XCTAssertEqual(old.reading, .noFigures)
        XCTAssertTrue(old.rows.isEmpty)
    }

    /// The 拷贝 text carries the app version, the headline and every row, numbers and marks only.
    func testCopiedTextHoldsTheRowsAndNothingElse() throws {
        let memory = Memory(footprint: 21 * Self.mib, peak: 26 * Self.mib, available: nil, goHeap: 9 * Self.mib)
        let resources = ExtensionResources.make(connected: true, reply: .snapshot(try snapshot(memory: memory)),
                                                monitor: nil, refused: false, now: Date())
        let lines = resources.text(appVersion: "1.0 (7)").split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.first, "Cuven Solomon 扩展资源")
        XCTAssertEqual(lines[1], "应用版本：1.0 (7)")
        XCTAssertTrue(lines[2].hasPrefix("内存在预算内：读取于 "))
        XCTAssertEqual(lines.count, 3 + resources.rows.count)
        XCTAssertTrue(lines[3].hasPrefix("内存占用：✓ 21.0 MiB（"))
        XCTAssertTrue(lines.contains { $0.hasPrefix("Go 堆（存活）：✓ 9.0 MiB（") })
        // Never the session id, carrier or anything from the snapshot besides the figures.
        XCTAssertFalse(lines.contains { $0.contains("https3") || $0.contains("\"S\"") })
    }

    /// DESIGN19 COST-A: the GC count and the process's CPU time, read on each reply and kept nowhere.
    func testCostFigures() throws {
        let memory = try XCTUnwrap(Memory.make(task: nil, goHeapLive: 9 * Self.mib, gcCycles: 412, cpuMillis: 83_456))
        XCTAssertEqual(memory.gcCycles, 412)
        let resources = ExtensionResources.make(connected: true, reply: .snapshot(try snapshot(memory: memory)),
                                                monitor: nil, refused: false, now: Date())
        XCTAssertEqual(resources.rows.first { $0.key == "Go 垃圾回收" }?.shownValue, "412 次")
        XCTAssertEqual(resources.rows.first { $0.key == "CPU 时间" }?.shownValue, "83.5 s")
        XCTAssertTrue(resources.text(appVersion: "1").contains("CPU 时间：83.5 s"), "拷贝 carries them for B0")
        XCTAssertEqual(ExtensionResources.seconds(0), "0.0 s")
        XCTAssertEqual(ExtensionResources.seconds(49), "0.0 s")
        XCTAssertEqual(ExtensionResources.seconds(50), "0.1 s")
        XCTAssertEqual(ExtensionResources.seconds(-1), "—")
        XCTAssertNotNil(Memory.make(task: nil, goHeapLive: nil, gcCycles: 0, cpuMillis: nil), "one figure is enough")
        XCTAssertNil(Memory.make(task: nil, goHeapLive: -1, gcCycles: -1, cpuMillis: -5, idlePackets: -1),
                     "-1 is unknown: 「—」")
        let idle = try XCTUnwrap(Memory.make(task: nil, goHeapLive: nil, idlePackets: 37))
        let idleRows = ExtensionResources.make(connected: true, reply: .snapshot(try snapshot(memory: idle)),
                                               monitor: nil, refused: false, now: Date()).rows
        XCTAssertEqual(idleRows.first { $0.key == "空闲时发出的包" }?.shownValue, "37 个")
        // An extension that predates the figures: the memory still decodes.
        let older = try JSONDecoder().decode(Memory.self, from: Data(#"{"footprint":1048576}"#.utf8))
        XCTAssertNil(older.gcCycles)
        XCTAssertNil(older.cpuMillis)
    }
}
