import XCTest
@testable import Cuven

/// 监控's pure rules (MonitorLogic.swift, TrafficFormat.speed): smoothing, the fixed 60-slot
/// window, the chart scale's ladder and hysteresis, the tick grid, the frame and state rules, and
/// the widths of the formatted values. Logic only; no UI.
final class MonitorLogicTests: XCTestCase {
    // MARK: Smoothing

    func testSmootherStartsAtTheFirstSample() {
        var s = RateSmoother()
        XCTAssertNil(s.value)
        s.add(1_000_000, seconds: 1)
        XCTAssertEqual(s.value, 1_000_000)
    }

    func testSmootherMovesByTheTimeWeightedShare() throws {
        var s = RateSmoother()
        s.add(0, seconds: 1)
        s.add(1_000_000, seconds: 1)
        let weight = 1 - exp(-1 / RateSmoother.timeConstant)
        XCTAssertEqual(try XCTUnwrap(s.value), 1_000_000 * weight, accuracy: 0.001)
        // A sample after two seconds weighs more than one after one second.
        var slow = RateSmoother()
        slow.add(0, seconds: 1)
        slow.add(1_000_000, seconds: 2)
        XCTAssertGreaterThan(try XCTUnwrap(slow.value), try XCTUnwrap(s.value))
        XCTAssertEqual(RateSmoother.weight(seconds: 0), 0)
        XCTAssertEqual(RateSmoother.weight(seconds: -1), 0)
        XCTAssertEqual(RateSmoother.weight(seconds: .nan), 0)
    }

    func testSmootherDampsASingleSpike() throws {
        var s = RateSmoother()
        for _ in 0..<10 { s.add(100_000, seconds: 1) }
        s.add(10_000_000, seconds: 1)
        let afterSpike = try XCTUnwrap(s.value)
        XCTAssertLessThan(afterSpike, 4_000_000, "one spike moves the average by its weight only")
        XCTAssertGreaterThan(afterSpike, 100_000)
    }

    func testSmootherConvergesAndSnapsToZero() throws {
        var s = RateSmoother()
        s.add(5_000_000, seconds: 1)
        for _ in 0..<30 { s.add(2_000_000, seconds: 1) }
        XCTAssertEqual(try XCTUnwrap(s.value), 2_000_000, accuracy: 2_000)
        for _ in 0..<60 { s.add(0, seconds: 1) }
        XCTAssertEqual(s.value, 0, "an idle line reads 0, not a few bytes")
    }

    func testSmootherIgnoresBadSamples() {
        var s = RateSmoother()
        s.add(-5, seconds: 1)
        XCTAssertEqual(s.value, 0)
        s.add(.infinity, seconds: 1)
        XCTAssertEqual(s.value, 0)
        s.add(1_000, seconds: 0)
        XCTAssertEqual(s.value, 0, "no time passed: no weight")
        s.zero()
        XCTAssertEqual(s.value, 0)
        s.reset()
        XCTAssertNil(s.value)
    }

    // MARK: Series

    func testSeriesAlwaysHoldsSixtySlots() {
        var series = TickSeries()
        XCTAssertEqual(series.values.count, TickSeries.capacity)
        XCTAssertEqual(TickSeries.capacity, 60)
        XCTAssertTrue(series.values.allSatisfy { $0 == nil }, "the window is fixed from the start")
        XCTAssertEqual(series.peak, 0)
        series.push(5)
        XCTAssertEqual(series.values.count, 60)
        XCTAssertEqual(series.values.last, 5, "new values enter on the right")
        XCTAssertNil(series.values.first ?? nil)
        for i in 0..<100 { series.push(Double(i)) }
        XCTAssertEqual(series.values.count, 60)
        XCTAssertEqual(series.values.first, 40)
        XCTAssertEqual(series.values.last, 99)
        XCTAssertEqual(series.peak, 99)
        series.push(nil)
        XCTAssertEqual(series.values.count, 60)
        XCTAssertNil(series.values.last ?? nil)
        series.push(-3)
        XCTAssertEqual(series.values.last, 0)
        series.clear()
        XCTAssertTrue(series.values.allSatisfy { $0 == nil })
    }

    // MARK: Chart scale

    func testScaleLadderIsOneTwoFive() {
        XCTAssertEqual(MonitorScale.nice(above: 0), 10_000)
        XCTAssertEqual(MonitorScale.nice(above: 5_000), 10_000)
        XCTAssertEqual(MonitorScale.nice(above: 9_000), 10_000, "9 KB/s × 1.1 = 9.9 KB/s fits 10")
        XCTAssertEqual(MonitorScale.nice(above: 9_500), 20_000, "headroom")
        XCTAssertEqual(MonitorScale.nice(above: 40_000), 50_000)
        XCTAssertEqual(MonitorScale.nice(above: 60_000), 100_000)
        XCTAssertEqual(MonitorScale.nice(above: 1_500_000), 2_000_000)
        XCTAssertEqual(MonitorScale.nice(above: 12_400_000), 20_000_000)
        XCTAssertEqual(MonitorScale.nice(above: 3_000_000_000), 5_000_000_000)
        XCTAssertEqual(MonitorScale.nice(above: .nan), 10_000)
        XCTAssertEqual(MonitorScale.nice(above: -1), 10_000)
        // Every step is 1, 2 or 5 times a power of ten.
        var peak = 1.0
        while peak < 1e12 {
            let top = MonitorScale.nice(above: peak)
            XCTAssertGreaterThanOrEqual(top, peak * MonitorScale.headroom)
            let decade = pow(10, floor(log10(top)))
            // 10: log10 of an exact power of ten may land just under it.
            XCTAssertTrue([1.0, 2.0, 5.0, 10.0].contains((top / decade).rounded()), "\(top)")
            peak *= 1.7
        }
    }

    func testScaleLabelsHaveNoTrailingZeros() {
        XCTAssertEqual(MonitorScale.label(10_000), "10 KB/s")
        XCTAssertEqual(MonitorScale.label(500_000), "500 KB/s")
        XCTAssertEqual(MonitorScale.label(1_000_000), "1 MB/s")
        XCTAssertEqual(MonitorScale.label(2_000_000), "2 MB/s")
        XCTAssertEqual(MonitorScale.label(50_000_000), "50 MB/s")
        XCTAssertEqual(MonitorScale.label(1_000_000_000), "1 GB/s")
    }

    func testScaleGrowsAtOnce() {
        var tracker = MonitorScaleTracker()
        XCTAssertEqual(tracker.top, MonitorScale.minimumTop)
        tracker.update(peak: 3_000_000)
        XCTAssertEqual(tracker.top, 5_000_000, "a spike widens the axis on the same tick")
        tracker.update(peak: 4_000_000)
        XCTAssertEqual(tracker.top, 5_000_000)
    }

    func testScaleShrinksOnlyAfterTenLowTicks() {
        var tracker = MonitorScaleTracker()
        tracker.update(peak: 4_000_000)
        XCTAssertEqual(tracker.top, 5_000_000)
        for _ in 0..<(MonitorScaleTracker.shrinkAfterTicks - 1) {
            tracker.update(peak: 100_000)
            XCTAssertEqual(tracker.top, 5_000_000)
        }
        tracker.update(peak: 100_000)
        XCTAssertEqual(tracker.top, 200_000)
    }

    func testScaleLowRunRestartsWhenThePeakComesBack() {
        var tracker = MonitorScaleTracker()
        tracker.update(peak: 4_000_000)
        for _ in 0..<9 { tracker.update(peak: 100_000) }
        tracker.update(peak: 3_000_000)
        XCTAssertEqual(tracker.top, 5_000_000)
        for _ in 0..<9 { tracker.update(peak: 100_000) }
        XCTAssertEqual(tracker.top, 5_000_000, "the run of low ticks starts over")
        tracker.update(peak: 100_000)
        XCTAssertEqual(tracker.top, 200_000)
    }

    func testScaleHoldsWhileThePeakSitsInTheBand() {
        // 2.5 MB/s fits 5 MB/s, but 2.5 > 0.45 × 5: no shrink, whatever the wait.
        var tracker = MonitorScaleTracker()
        tracker.update(peak: 4_000_000)
        for _ in 0..<100 { tracker.update(peak: 2_500_000) }
        XCTAssertEqual(tracker.top, 5_000_000)
        tracker.reset()
        XCTAssertEqual(tracker.top, MonitorScale.minimumTop)
    }

    // MARK: Tick grid

    func testTickGridKeepsItsCadence() {
        let second = Duration.seconds(1)
        // A quick reply: the next tick is the next grid point.
        XCTAssertEqual(MonitorTick.nextOffset(after: .zero, elapsed: .milliseconds(40), interval: second), .seconds(1))
        XCTAssertEqual(MonitorTick.nextOffset(after: .seconds(5), elapsed: .milliseconds(5_900), interval: second),
                       .seconds(6))
        // Busy past several points: the missed ones are skipped, never run late.
        XCTAssertEqual(MonitorTick.nextOffset(after: .seconds(5), elapsed: .milliseconds(8_300), interval: second),
                       .seconds(9))
        // Exactly on a point: strictly after it.
        XCTAssertEqual(MonitorTick.nextOffset(after: .seconds(5), elapsed: .seconds(6), interval: second), .seconds(7))
        XCTAssertEqual(MonitorTick.nextOffset(after: .seconds(5), elapsed: .seconds(9), interval: second), .seconds(10))
        XCTAssertEqual(MonitorTick.interval, .seconds(1))
    }

    // MARK: State

    func testStateRules() {
        func make(_ mode: MonitorMode, reasserting: Bool = false, phase: Bool = false, data: Bool = true,
                  age: TimeInterval = 0.5) -> MonitorState {
            MonitorState.make(mode: mode, reasserting: reasserting, reconnectingPhase: phase, hasData: data,
                              dataAge: age)
        }
        XCTAssertEqual(make(.notConnected), .notConnected)
        XCTAssertEqual(make(.connecting), .connecting)
        XCTAssertEqual(make(.live), .live)
        XCTAssertEqual(make(.live, data: false), .waiting)
        XCTAssertEqual(make(.live, data: false, age: 6), .quiet)
        XCTAssertEqual(make(.live, age: 4.9), .live, "a few late replies change nothing")
        XCTAssertEqual(make(.live, age: 5.1), .quiet)
        XCTAssertEqual(make(.live, phase: true), .reconnecting)
        XCTAssertEqual(make(.live, reasserting: true, age: 30), .reconnecting, "the system's reconnect always shows")
        XCTAssertTrue(MonitorState.live.connected)
        XCTAssertTrue(MonitorState.quiet.connected)
        XCTAssertFalse(MonitorState.connecting.connected)
        XCTAssertFalse(MonitorState.notConnected.connected)
    }

    // MARK: Frames

    private func sample(_ t: Int64, down: Int64, up: Int64 = 0, session: String = "A",
                        reconnecting: Bool = false) -> MonitorSample {
        MonitorSample(session: session, t: t, up: up, down: down, reconnecting: reconnecting)
    }

    func testFirstSampleHasNoRateButHasTotals() {
        var ticker = MonitorTicker()
        let frame = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 5_000, up: 700),
                                   dataAge: 0.1)
        XCTAssertEqual(frame.state, .live)
        XCTAssertNil(frame.down)
        XCTAssertNil(frame.up)
        XCTAssertEqual(frame.downloaded, 5_000)
        XCTAssertEqual(frame.uploaded, 700)
        XCTAssertEqual(frame.downSeries.count, 60)
        XCTAssertNil(frame.downSeries.last ?? nil)
    }

    func testRatesComeFromNewSnapshotsAndHoldBetweenThem() throws {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 0), dataAge: 0.1)
        let second = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 1_000_000), dataAge: 0.1)
        XCTAssertEqual(try XCTUnwrap(second.down), 1_000_000, accuracy: 0.001, "the first rate seeds the average")
        XCTAssertEqual(second.downSeries.last ?? nil, second.down)
        // No reply since the last tick: the same snapshot again holds the rate.
        let held = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 1_000_000), dataAge: 1.1)
        XCTAssertEqual(held.down, second.down)
        XCTAssertEqual(held.downSeries.last ?? nil, second.down)
        // A slower second: smoothed toward the new raw rate, not jumped to it.
        let third = ticker.advance(mode: .live, reasserting: false, sample: sample(3_000, down: 1_200_000), dataAge: 0.1)
        let value = try XCTUnwrap(third.down)
        XCTAssertLessThan(value, 1_000_000)
        XCTAssertGreaterThan(value, 200_000)
    }

    func testCounterDecreaseCountsAsZero() throws {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 9_000), dataAge: 0)
        let frame = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 1_000), dataAge: 0)
        XCTAssertEqual(frame.down, 0)
    }

    func testANewSessionStartsTheRatesOver() {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 0), dataAge: 0)
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 500_000), dataAge: 0)
        let frame = ticker.advance(mode: .live, reasserting: false, sample: sample(3_000, down: 10, session: "B"),
                                   dataAge: 0)
        XCTAssertNil(frame.down)
        XCTAssertEqual(frame.downloaded, 10)
    }

    func testALongClockGapOnlyMovesTheReference() throws {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 0), dataAge: 0)
        let before = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 100_000), dataAge: 0)
        let gap = ticker.advance(mode: .live, reasserting: false, sample: sample(9_000, down: 90_000_000), dataAge: 0)
        XCTAssertEqual(gap.down, before.down, "a 7 s gap is not a rate")
        let after = ticker.advance(mode: .live, reasserting: false, sample: sample(10_000, down: 90_100_000), dataAge: 0)
        XCTAssertEqual(try XCTUnwrap(after.down), 100_000, accuracy: 1)
    }

    func testReconnectingReadsZeroAndKeepsTotals() {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 0), dataAge: 0)
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 800_000), dataAge: 0)
        let frame = ticker.advance(mode: .live, reasserting: true, sample: sample(2_000, down: 800_000), dataAge: 1)
        XCTAssertEqual(frame.state, .reconnecting)
        XCTAssertEqual(frame.down, 0)
        XCTAssertEqual(frame.downSeries.last ?? nil, 0)
        XCTAssertEqual(frame.downloaded, 800_000)
        let phase = ticker.advance(mode: .live, reasserting: false,
                                   sample: sample(3_000, down: 800_000, reconnecting: true), dataAge: 0)
        XCTAssertEqual(phase.state, .reconnecting)
        XCTAssertEqual(phase.down, 0)
    }

    func testQuietDropsTheRatesAndLeavesAGap() {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 0), dataAge: 0)
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 800_000), dataAge: 0)
        let frame = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 800_000), dataAge: 6)
        XCTAssertEqual(frame.state, .quiet)
        XCTAssertNil(frame.down)
        XCTAssertNil(frame.downSeries.last ?? nil)
        XCTAssertNotNil(frame.downSeries[58], "what was drawn stays")
        XCTAssertEqual(frame.downloaded, 800_000, "the totals stay")
    }

    func testLeavingLiveClearsEverything() {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 0), dataAge: 0)
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 80_000_000), dataAge: 0)
        let frame = ticker.advance(mode: .notConnected, reasserting: false, sample: nil, dataAge: 0)
        XCTAssertEqual(frame.state, .notConnected)
        XCTAssertNil(frame.down)
        XCTAssertNil(frame.downloaded)
        XCTAssertTrue(frame.downSeries.allSatisfy { $0 == nil })
        XCTAssertEqual(frame.scaleTop, MonitorScale.minimumTop)
        XCTAssertEqual(ticker.advance(mode: .connecting, reasserting: false, sample: nil, dataAge: 0).state, .connecting)
    }

    func testTheSeriesFeedTheScale() {
        var ticker = MonitorTicker()
        _ = ticker.advance(mode: .live, reasserting: false, sample: sample(1_000, down: 0), dataAge: 0)
        let frame = ticker.advance(mode: .live, reasserting: false, sample: sample(2_000, down: 3_000_000), dataAge: 0)
        XCTAssertEqual(frame.scaleTop, 5_000_000)
    }

    // MARK: Details

    func testDetailsInPlainWords() throws {
        let s = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: Data(TunnelStatsTests.sampleJSON.utf8))
        let details = MonitorDetails.make(s)
        XCTAssertEqual(details.line, "主线路")
        XCTAssertEqual(details.encryption, "抗量子", "the session reports X25519MLKEM768")
        XCTAssertEqual(details.reconnects, "1 次")
        XCTAssertEqual(details.networkChanges, "—", "not reported by this snapshot")
        XCTAssertEqual(details.protections.map(\.title), ["断线时阻断流量", "防止应用绕过", "加密域名查询", "IPv6 防泄漏"])
        XCTAssertEqual(details.protections.map(\.value), ["已开启", "已开启", "已开启", "已开启"])
        XCTAssertEqual(MonitorDetails.times(-2), "0 次")
        XCTAssertEqual(MonitorDetails.line("tcp"), "备用线路")
        XCTAssertEqual(MonitorDetails.line("rome-t"), "备用线路")
        XCTAssertEqual(MonitorDetails.line(nil), "—")
    }

    /// Truth over settings: nothing reads as on before the session says so.
    func testDetailsBeforeTheSessionReportsAreUnknown() {
        let details = MonitorDetails.make(nil)
        XCTAssertEqual(details, .empty)
        XCTAssertEqual(details.encryption, "—")
        XCTAssertFalse(details.protections.isEmpty)
        XCTAssertTrue(details.protections.allSatisfy { $0.value == "—" })
    }

    /// 抗量子 only when the session reports a post-quantum handshake.
    func testEncryptionFollowsTheReportedHandshake() {
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: "X25519MLKEM768", postQuantum: "negotiated"), "抗量子")
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: "x25519mlkem768", postQuantum: "classical"), "抗量子")
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: "X25519", postQuantum: "negotiated"), "标准",
                       "a setting or a claim is not a handshake")
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: nil, postQuantum: "required"), "—")
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: nil, postQuantum: "negotiated"), "—")
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: "", postQuantum: "unknown"), "—")
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: nil, postQuantum: "classical"), "标准")
        XCTAssertEqual(MonitorDetails.encryption(keyExchange: nil, postQuantum: "notApplicable"), "标准")
    }

    func testProtectionValuesArePlain() {
        XCTAssertEqual(MonitorDetails.value(.on), "已开启")
        XCTAssertEqual(MonitorDetails.value(.partial), "部分")
        XCTAssertEqual(MonitorDetails.value(.off), "未开启")
        XCTAssertEqual(MonitorDetails.value(.unavailable), "—")
        XCTAssertEqual(MonitorDetails.value(.intercepting), "拦截中")
        XCTAssertFalse(MonitorDetails.protections(ProtectionSummary(rows: [], enabledCount: 0, header: "", configured: false))
            .contains { $0.id == .postQuantum })
    }

    func testModeShowsOnlyWhileConnected() {
        XCTAssertEqual(MonitorProtectionMode.title(connected: true, smartMode: true, highSecurity: false), "智能模式")
        XCTAssertEqual(MonitorProtectionMode.title(connected: true, smartMode: true, highSecurity: true), "智能模式")
        XCTAssertEqual(MonitorProtectionMode.title(connected: true, smartMode: false, highSecurity: true), "高安全模式")
        XCTAssertEqual(MonitorProtectionMode.title(connected: true, smartMode: false, highSecurity: false), "标准模式")
        XCTAssertEqual(MonitorProtectionMode.title(connected: false, smartMode: true, highSecurity: false), "—")
        XCTAssertEqual(MonitorProtectionMode.title(connected: true, smartMode: nil, highSecurity: nil), "—")
    }

    // MARK: Formatting widths

    /// Every value 监控 prints fits the reserved field: at most four characters, digits and at
    /// most one dot, in a unit from a fixed set.
    func testSpeedValuesFitTheirField() {
        var v = 0.0
        // Up to 5 TB/s: four characters hold up to 9999 GB/s.
        while v < 5e10 {
            for probe in [v, v * 0.999, v * 1.0005, v * 9.995, v * 99.95] {
                let formatted = TrafficFormat.speed(probe)
                XCTAssertLessThanOrEqual(formatted.value.count, 4, "\(probe) → \(formatted.value)")
                XCTAssertTrue(TrafficFormat.speedUnits.contains(formatted.unit), "\(probe) → \(formatted.unit)")
                XCTAssertTrue(formatted.value.allSatisfy { $0.isNumber || $0 == "." })
                XCTAssertLessThanOrEqual(formatted.value.filter { $0 == "." }.count, 1)
            }
            v = v == 0 ? 1 : v * 1.37
        }
    }

    func testSpeedFormatting() {
        XCTAssertEqual(TrafficFormat.speed(0).value, "0")
        XCTAssertEqual(TrafficFormat.speed(0).unit, "KB/s", "never B/s")
        XCTAssertEqual(TrafficFormat.speed(40).value, "0")
        XCTAssertEqual(TrafficFormat.speed(400).value, "0.4")
        XCTAssertEqual(TrafficFormat.speed(9_940).value, "9.9")
        XCTAssertEqual(TrafficFormat.speed(9_960).value, "10")
        XCTAssertEqual(TrafficFormat.speed(999_400).value, "999")
        XCTAssertEqual(TrafficFormat.speed(999_600).value, "1.00")
        XCTAssertEqual(TrafficFormat.speed(999_600).unit, "MB/s")
        XCTAssertEqual(TrafficFormat.speed(12_400_000).value, "12.4")
        XCTAssertEqual(TrafficFormat.speed(124_000_000).value, "124")
        XCTAssertEqual(TrafficFormat.speed(2_500_000_000).value, "2.50")
        XCTAssertEqual(TrafficFormat.speed(2_500_000_000).unit, "GB/s")
        XCTAssertEqual(TrafficFormat.speed(-1).value, "0")
        XCTAssertEqual(TrafficFormat.speed(.nan).value, "0")
        XCTAssertEqual(TrafficFormat.speed(.infinity).value, "0")
        XCTAssertEqual(TrafficFormat.speedText(1_230_000), "1.23 MB/s")
    }

    func testByteValuesFitTheirField() {
        var v: Int64 = 1
        while v < Int64(5e15) {
            for probe in [v, v - 1, v + v / 3] {
                let formatted = TrafficFormat.bytes(probe)
                XCTAssertLessThanOrEqual(formatted.value.count, 4, "\(probe) → \(formatted.value)")
                XCTAssertTrue(["B", "KB", "MB", "GB", "TB"].contains(formatted.unit))
            }
            v = v * 3 / 2 + 1
        }
    }

    func testUptimeIsDigitsInFixedSlots() {
        XCTAssertEqual(TrafficFormat.duration(0), "0:00:00")
        XCTAssertEqual(TrafficFormat.duration(59), "0:00:59")
        XCTAssertEqual(TrafficFormat.duration(3_600), "1:00:00")
        // Within an hour, every second has the same number of characters.
        let widths = Set((0..<3_600).map { TrafficFormat.duration(Int64($0)).count })
        XCTAssertEqual(widths, [7])
    }

    // MARK: Chart geometry

    func testChartRunsSplitAtGaps() {
        var values: [Double?] = Array(repeating: nil, count: 60)
        values[10] = 1
        values[11] = 2
        values[13] = 3
        values[59] = 4
        let runs = MonitorChartGeometry.runs(values)
        XCTAssertEqual(runs.map { $0.map(\.index) }, [[10, 11], [13], [59]])
        XCTAssertTrue(MonitorChartGeometry.runs(Array(repeating: nil, count: 60)).isEmpty)
    }

    func testChartPointsUseTheFixedWindowAndClip() {
        let plot = CGRect(x: 0, y: 10, width: 590, height: 100)
        let first = MonitorChartGeometry.point(.init(index: 0, value: 0), in: plot, top: 1_000)
        XCTAssertEqual(first, CGPoint(x: 0, y: 110))
        let last = MonitorChartGeometry.point(.init(index: 59, value: 1_000), in: plot, top: 1_000)
        XCTAssertEqual(last, CGPoint(x: 590, y: 10))
        let half = MonitorChartGeometry.point(.init(index: 59, value: 500), in: plot, top: 1_000)
        XCTAssertEqual(half.y, 60)
        let over = MonitorChartGeometry.point(.init(index: 30, value: 9_000), in: plot, top: 1_000)
        XCTAssertEqual(over.y, 10, "values above the top are clipped to it")
        XCTAssertEqual(over.x, 300, accuracy: 0.001)
    }
}
