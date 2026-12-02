import Foundation
import XCTest
@testable import Cuven

/// 测速's pure logic (SPEC10 §2): statistics, throughput windows, the meter, the size ladder, the
/// Server-Timing header, the DNS probe, packet loss bookkeeping, the plan and the number formats.
/// No network.
final class SpeedTestLogicTests: XCTestCase {
    // MARK: SpeedStats

    func testMedianAndPercentile() {
        XCTAssertNil(SpeedStats.median([]))
        XCTAssertEqual(SpeedStats.median([3]), 3)
        XCTAssertEqual(SpeedStats.median([5, 1, 3]), 3)
        XCTAssertEqual(SpeedStats.median([4, 1, 3, 2]), 2.5)
        XCTAssertEqual(SpeedStats.median([1, .nan, 3, .infinity]), 2, "values that are not finite are ignored")
        // Linear interpolation between ranks: rank 0.9 × 9 = 8.1 → 9 + 0.1 × (10 − 9).
        XCTAssertEqual(SpeedStats.p90(Array(1...10).map(Double.init))!, 9.1, accuracy: 1e-9)
        XCTAssertEqual(SpeedStats.p90([7]), 7)
        XCTAssertEqual(SpeedStats.p90([10, 0]), 9)
        XCTAssertEqual(SpeedStats.percentile([1, 2, 3], 0), 1)
        XCTAssertEqual(SpeedStats.percentile([1, 2, 3], 1), 3)
        XCTAssertNil(SpeedStats.p90([.nan]))
    }

    func testJitterIsTheMeanDifferenceBetweenConsecutiveValues() {
        XCTAssertNil(SpeedStats.jitter([]))
        XCTAssertNil(SpeedStats.jitter([5]))
        XCTAssertEqual(SpeedStats.jitter([10, 12]), 2)
        // |12−10| + |9−12| + |9−9| = 5 over 3 differences, in the order given (not sorted).
        XCTAssertEqual(SpeedStats.jitter([10, 12, 9, 9])!, 5.0 / 3.0, accuracy: 1e-12)
    }

    func testLiveReadingIsTheLatestSampleUntilThreeThenTheP90() {
        func samples(_ values: [Double]) -> [SpeedSample] {
            values.enumerated().map { SpeedSample(time: Double($0.offset + 1) * 0.5, mbps: $0.element) }
        }
        XCTAssertNil(SpeedStats.liveReading([]))
        XCTAssertEqual(SpeedStats.liveReading(samples([5])), 5)
        XCTAssertEqual(SpeedStats.liveReading(samples([5, 50])), 50)
        XCTAssertEqual(SpeedStats.liveReading(samples([10, 50, 20]))!, 44, accuracy: 1e-9)
    }

    func testFinalReadingLeavesOutTheFirstSecond() {
        let samples = [
            SpeedSample(time: 0.5, mbps: 100), SpeedSample(time: 1.0, mbps: 100),
            SpeedSample(time: 1.5, mbps: 10), SpeedSample(time: 2.0, mbps: 10),
        ]
        XCTAssertEqual(SpeedStats.finalReading(samples, slowStart: 1), 10)
        // A phase that ended within the first second keeps all its samples.
        XCTAssertEqual(SpeedStats.finalReading(Array(samples.prefix(2)), slowStart: 1), 100)
        XCTAssertNil(SpeedStats.finalReading([], slowStart: 1))
    }

    func testDirectionResultAppendAndFinish() {
        var result = SpeedDirectionResult(plannedDuration: 10)
        result.append([])
        XCTAssertNil(result.reading)
        result.append([SpeedSample(time: 0.5, mbps: 80), SpeedSample(time: 1.0, mbps: 90)])
        XCTAssertEqual(result.reading, 90)
        XCTAssertNil(result.p90, "no line before 5 samples")
        result.append((3...5).map { SpeedSample(time: Double($0) * 0.5, mbps: 10) })
        XCTAssertEqual(result.samples.count, 5)
        XCTAssertEqual(result.p90, result.reading)
        XCTAssertEqual(result.reading!, SpeedStats.p90([80, 90, 10, 10, 10])!, accuracy: 1e-9)
        result.finish(slowStart: 1)
        XCTAssertEqual(result.reading, 10, "the final value leaves out the first second")
        XCTAssertEqual(result.p90, 10)
    }

    // MARK: ThroughputWindow

    func testFirstSampleNeedsHalfASecondAndTheMinimumBytes() {
        var window = ThroughputWindow(windowLength: 0.5, minimumFirstBytes: 64_000)
        XCTAssertEqual(window.record(10_000, at: 100.0), [])
        XCTAssertEqual(window.record(10_000, at: 100.3), [])
        XCTAssertEqual(window.advance(to: 100.6), [], "0.6 s passed but only 20 kB")
        XCTAssertEqual(window.record(10_000, at: 100.6), [])
        // The bytes reach 64 kB at 0.8 s: the first sample covers 0…0.8 s with these bytes.
        let samples = window.record(40_000, at: 100.8)
        XCTAssertEqual(samples.count, 1)
        XCTAssertEqual(samples[0].time, 0.8, accuracy: 1e-9)
        XCTAssertEqual(samples[0].mbps, 70_000 * 8 / 0.8 / 1e6, accuracy: 1e-9)
        // The next window is 0.8…1.3 s.
        XCTAssertEqual(window.record(50_000, at: 101.0), [])
        XCTAssertEqual(window.advance(to: 101.25), [])
        let next = window.advance(to: 101.35)
        XCTAssertEqual(next.count, 1)
        XCTAssertEqual(next[0].time, 1.3, accuracy: 1e-9)
        XCTAssertEqual(next[0].mbps, 50_000 * 8 / 0.5 / 1e6, accuracy: 1e-9)
    }

    func testWindowsCloseOnTheirBoundariesAndStallsAreZero() {
        var window = ThroughputWindow(windowLength: 0.5, minimumFirstBytes: 1000)
        _ = window.record(100_000, at: 0)
        _ = window.record(100_000, at: 0.2)
        // A late tick still closes the first window exactly at 0.5 s.
        let first = window.advance(to: 0.55)
        XCTAssertEqual(first, [SpeedSample(time: 0.5, mbps: 200_000 * 8 / 0.5 / 1e6)])
        // Bytes that arrive exactly at a window's end belong to the next window.
        XCTAssertEqual(window.record(25_000, at: 1.0), [SpeedSample(time: 1.0, mbps: 0)])
        // Nothing for a while: one sample per window, the first with the 25 kB.
        let stall = window.advance(to: 2.1)
        XCTAssertEqual(stall.map(\.time), [1.5, 2.0])
        XCTAssertEqual(stall[0].mbps, 25_000 * 8 / 0.5 / 1e6, accuracy: 1e-9)
        XCTAssertEqual(stall[1].mbps, 0)
        XCTAssertEqual(window.totalBytes, 225_000)
        XCTAssertEqual(window.elapsed(at: 2.1), 2.1, accuracy: 1e-9)
        // Time never runs backwards.
        XCTAssertEqual(window.advance(to: 1.0), [])
        XCTAssertEqual(window.elapsed(at: 1.0), 2.1, accuracy: 1e-9)
    }

    func testFinishKeepsALongEnoughPartialWindow() {
        var window = ThroughputWindow(windowLength: 0.5, minimumFirstBytes: 1000)
        _ = window.record(50_000, at: 0)
        _ = window.advance(to: 0.5)
        _ = window.record(10_000, at: 0.6)
        // 0.5…0.7 is shorter than half a window: dropped.
        XCTAssertEqual(window.finish(at: 0.7), [])

        var longer = ThroughputWindow(windowLength: 0.5, minimumFirstBytes: 1000)
        _ = longer.record(50_000, at: 0)
        _ = longer.advance(to: 0.5)
        _ = longer.record(10_000, at: 0.6)
        let samples = longer.finish(at: 0.8)
        XCTAssertEqual(samples.count, 1)
        XCTAssertEqual(samples[0].time, 0.8, accuracy: 1e-9)
        XCTAssertEqual(samples[0].mbps, 10_000 * 8 / 0.3 / 1e6, accuracy: 1e-9)
    }

    func testFinishBeforeTheFirstWindowGivesOneSampleWhenItCan() {
        // A cap reached in 0.3 s on a fast path: one sample for the whole transfer.
        var fast = ThroughputWindow(windowLength: 0.5, minimumFirstBytes: 64_000)
        _ = fast.record(1_000_000, at: 10)
        _ = fast.record(1_000_000, at: 10.3)
        let samples = fast.finish(at: 10.3)
        XCTAssertEqual(samples.count, 1)
        XCTAssertEqual(samples[0].time, 0.3, accuracy: 1e-9)
        XCTAssertEqual(samples[0].mbps, 2_000_000 * 8 / 0.3 / 1e6, accuracy: 1e-6)
        // Too short to mean anything (under a fifth of a window), or no bytes at all: nothing.
        var instant = ThroughputWindow()
        _ = instant.record(1_000_000, at: 10)
        XCTAssertEqual(instant.finish(at: 10.05), [])
        var empty = ThroughputWindow()
        XCTAssertEqual(empty.finish(at: 3), [])
        XCTAssertEqual(empty.advance(to: 3), [])
        XCTAssertNil(empty.origin)
    }

    // MARK: DirectionMeter

    func testMeterEndsTenSecondsAfterTheFirstByte() {
        var meter = DirectionMeter(duration: 10, cap: 200_000_000, windowLength: 0.5, minimumFirstBytes: 64_000)
        XCTAssertEqual(meter.fraction(at: 50), 0)
        var samples: [SpeedSample] = []
        // 125 kB every 0.1 s, the last at 9.8 s: 10 Mbps.
        for step in 0..<99 {
            samples += meter.record(125_000, at: 50 + Double(step) * 0.1)
            if step == 49 {
                XCTAssertEqual(meter.fraction(at: 55), 0.5, accuracy: 1e-6)
            }
        }
        XCTAssertFalse(meter.isDone)
        samples += meter.advance(to: 60.3)
        XCTAssertTrue(meter.isDone)
        XCTAssertEqual(meter.fraction(at: 60.3), 1)
        XCTAssertEqual(samples.count, 20)
        XCTAssertEqual(samples.last!.time, 10, accuracy: 1e-9, "the last window ends at the phase's end")
        XCTAssertEqual(samples[5].mbps, 10, accuracy: 0.01)
        // Bytes after the end count as used, not as throughput.
        let before = meter.bytes
        XCTAssertEqual(meter.record(1000, at: 60.4), [])
        XCTAssertEqual(meter.bytes, before + 1000)
    }

    func testMeterEndsAtTheCap() {
        var meter = DirectionMeter(duration: 10, cap: 1_000_000, windowLength: 0.5, minimumFirstBytes: 64_000)
        _ = meter.record(400_000, at: 0)
        XCTAssertEqual(meter.remaining, 600_000)
        XCTAssertEqual(meter.fraction(at: 0.1), 0.4, accuracy: 1e-9)
        _ = meter.record(400_000, at: 0.6)
        let last = meter.record(200_000, at: 1.0)
        XCTAssertTrue(meter.isDone)
        XCTAssertEqual(meter.remaining, 0)
        XCTAssertEqual(last.last?.time ?? 0, 1.0, accuracy: 1e-9)
        XCTAssertEqual(meter.advance(to: 20), [], "nothing after the end")
    }

    func testMeterFinishWhenNoRequestFits() {
        var meter = DirectionMeter(duration: 10, cap: 1_000_000, windowLength: 0.5, minimumFirstBytes: 1000)
        _ = meter.record(100_000, at: 0)
        _ = meter.advance(to: 0.5)
        _ = meter.record(100_000, at: 0.7)
        let samples = meter.finish(at: 1.0)
        XCTAssertTrue(meter.isDone)
        XCTAssertEqual(samples.map(\.time), [1.0])
        XCTAssertEqual(meter.finish(at: 2), [])
    }

    // MARK: SizeLadder

    func testLadderStepsUpAfterFastRequestsOnly() {
        var ladder = SizeLadder.download
        XCTAssertEqual(ladder.current, 100_000)
        ladder.record(duration: 0.2)
        XCTAssertEqual(ladder.current, 1_000_000)
        ladder.record(duration: 1.5)
        XCTAssertEqual(ladder.current, 1_000_000, "1.5 s is not under 1.5 s: the size stays")
        ladder.record(duration: 1.49)
        ladder.record(duration: 0.1)
        ladder.record(duration: 0.1)
        XCTAssertEqual(ladder.current, 100_000_000)
        ladder.record(duration: 0.1)
        XCTAssertEqual(ladder.current, 100_000_000, "the top step stays")
        XCTAssertEqual(SizeLadder.upload.steps, [100_000, 1_000_000, 10_000_000, 25_000_000, 50_000_000])
        XCTAssertEqual(SizeLadder.upload.largest, 50_000_000)
    }

    func testRefusedSizeStepsDownForGood() {
        var ladder = SizeLadder.download
        for _ in 0..<4 { ladder.record(duration: 0.1) }
        XCTAssertEqual(ladder.current, 100_000_000)
        XCTAssertTrue(ladder.refuse())
        XCTAssertEqual(ladder.current, 25_000_000)
        ladder.record(duration: 0.1)
        XCTAssertEqual(ladder.current, 25_000_000, "never back up to a refused size")
        var first = SizeLadder.upload
        XCTAssertFalse(first.refuse(), "no smaller step")
        XCTAssertEqual(first.current, 100_000)
        XCTAssertTrue(SpeedTestRunner.refusesSize(.httpStatus(403)))
        XCTAssertTrue(SpeedTestRunner.refusesSize(.httpStatus(413)))
        XCTAssertFalse(SpeedTestRunner.refusesSize(.httpStatus(429)))
        XCTAssertFalse(SpeedTestRunner.refusesSize(.unreachable))
    }

    func testLadderSizeStaysUnderTheCap() {
        var ladder = SizeLadder.download
        ladder.record(duration: 0.1)
        ladder.record(duration: 0.1)
        XCTAssertEqual(ladder.nextSize(remaining: 50_000_000), 10_000_000)
        XCTAssertEqual(ladder.nextSize(remaining: 3_000_000), 3_000_000)
        XCTAssertNil(ladder.nextSize(remaining: 0))
        XCTAssertNil(ladder.nextSize(remaining: -5))
    }

    // MARK: ServerTiming

    func testServerTimingMetrics() {
        let request = "cfRequestDuration"
        XCTAssertEqual(ServerTiming.duration(of: request, in: "cfRequestDuration;dur=12.5"), 12.5)
        XCTAssertEqual(
            ServerTiming.duration(of: request, in: #"cfL4;desc="?proto=TCP,rtt=1;x=2", cfRequestDuration;desc="a";dur="7""#),
            7, "commas and semicolons inside quoted strings do not split"
        )
        XCTAssertEqual(ServerTiming.duration(of: request, in: "CFREQUESTDURATION ; DUR = 3"), 3)
        XCTAssertEqual(ServerTiming.duration(of: "edge", in: "cdn;dur=1, edge;dur=2"), 2)
        XCTAssertNil(ServerTiming.duration(of: request, in: nil))
        XCTAssertNil(ServerTiming.duration(of: request, in: ""))
        XCTAssertNil(ServerTiming.duration(of: request, in: "cfRequestDuration"))
        XCTAssertNil(ServerTiming.duration(of: request, in: "cfRequestDuration;dur=abc"))
        XCTAssertNil(ServerTiming.duration(of: request, in: "cfRequestDuration;dur=-1"))
        XCTAssertNil(ServerTiming.duration(of: request, in: "cfRequestDurationX;dur=4"))
        XCTAssertNil(ServerTiming.duration(of: request, in: #"cfL4;desc="cfRequestDuration;dur=9""#))
        XCTAssertEqual(
            ServerTiming.metrics(in: #"a;dur=1, b, c;desc="x,y";dur=2"#),
            [.init(name: "a", duration: 1), .init(name: "b", duration: nil), .init(name: "c", duration: 2)]
        )
    }

    func testServerProcessingTime() {
        // What speed.cloudflare.com sends today (two header lines, joined by the system).
        let today = #"cfSpeedEdge;dur=5, cfSpeedWorker;dur=23, cfL4;desc="?proto=TCP&rtt=9426&min_rtt=9152&sent=4""#
        XCTAssertEqual(ServerTiming.serverProcessingMs(in: today), 28)
        // cfRequestDuration wins when it is there, in any of its spellings.
        XCTAssertEqual(ServerTiming.serverProcessingMs(in: "cfSpeedEdge;dur=5, cfRequestDuration;dur=12"), 12)
        XCTAssertEqual(ServerTiming.serverProcessingMs(in: "cfReqDur;dur=4.5"), 4.5)
        // A zero request duration falls back to the cfSpeed metrics.
        XCTAssertEqual(ServerTiming.serverProcessingMs(in: "cfRequestDuration;dur=0, cfSpeedWorker;dur=9"), 9)
        XCTAssertNil(ServerTiming.serverProcessingMs(in: "cfL4;desc=\"x\""))
        XCTAssertNil(ServerTiming.serverProcessingMs(in: "cfSpeedEdge;dur=0"))
        XCTAssertNil(ServerTiming.serverProcessingMs(in: "edge;dur=30"), "other metrics are not the speed test's")
        XCTAssertNil(ServerTiming.serverProcessingMs(in: nil))
    }

    func testLatencySampleSubtractsTheServersTime() {
        let start = Date(timeIntervalSinceReferenceDate: 1000)
        let response = start.addingTimeInterval(0.1)
        XCTAssertEqual(
            ServerTiming.latencyMs(requestStart: start, responseStart: response, serverTiming: "cfRequestDuration;dur=12")!,
            88, accuracy: 1e-6
        )
        XCTAssertEqual(ServerTiming.latencyMs(requestStart: start, responseStart: response, serverTiming: nil)!, 100, accuracy: 1e-6)
        XCTAssertEqual(
            ServerTiming.latencyMs(
                requestStart: start, responseStart: response, serverTiming: "cfSpeedEdge;dur=5, cfSpeedWorker;dur=23"
            )!,
            72, accuracy: 1e-6
        )
        XCTAssertEqual(
            ServerTiming.latencyMs(requestStart: start, responseStart: response, serverTiming: "cfRequestDuration;dur=150"),
            0
        )
        XCTAssertNil(ServerTiming.latencyMs(requestStart: nil, responseStart: response, serverTiming: nil))
        XCTAssertNil(ServerTiming.latencyMs(requestStart: start, responseStart: nil, serverTiming: nil))
        XCTAssertNil(ServerTiming.latencyMs(requestStart: response, responseStart: start, serverTiming: nil))
    }

    // MARK: DNSProbePacket

    func testQueryBytes() {
        let query = [UInt8](DNSProbePacket.query(id: 0x1234))
        let header: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        var question: [UInt8] = [5]
        question += Array("speed".utf8)
        question += [10]
        question += Array("cloudflare".utf8)
        question += [3]
        question += Array("com".utf8)
        question += [0, 0, 1, 0, 1] // root label, type A, class IN
        XCTAssertEqual(query, header + question)
        XCTAssertEqual(Array(DNSProbePacket.query(id: 999).prefix(2)), [0x03, 0xE7], "the ID is the sequence number")
    }

    /// The query turned into an answer: QR set, RA set, one A record after the question.
    private func answer(to query: Data, rcode: UInt8 = 0) -> Data {
        var bytes = [UInt8](query)
        bytes[2] |= 0x80
        bytes[3] = 0x80 | rcode
        bytes[7] = 1
        bytes += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 16, 1, 1]
        return Data(bytes)
    }

    func testResponseMatching() {
        XCTAssertEqual(DNSProbePacket.responseID(answer(to: DNSProbePacket.query(id: 7))), 7)
        XCTAssertEqual(DNSProbePacket.responseID(answer(to: DNSProbePacket.query(id: 999), rcode: 2)), 999,
                       "an error answer still answers")
        // DNS 0x20: the name may come back in mixed case.
        XCTAssertEqual(DNSProbePacket.responseID(answer(to: DNSProbePacket.query(id: 8, name: "SpEeD.CloudFlare.COM"))), 8)
        // The answer's records start at a slice offset.
        let slice = (Data([0xFF, 0xFF]) + answer(to: DNSProbePacket.query(id: 9))).dropFirst(2)
        XCTAssertEqual(DNSProbePacket.responseID(slice), 9)
    }

    func testResponseRejections() {
        let query = DNSProbePacket.query(id: 5)
        XCTAssertNil(DNSProbePacket.responseID(query), "a query is not an answer")
        XCTAssertNil(DNSProbePacket.responseID(answer(to: DNSProbePacket.query(id: 5, name: "example.com"))))
        XCTAssertNil(DNSProbePacket.responseID(Data([0, 5, 0x81])))
        XCTAssertNil(DNSProbePacket.responseID(Data()))
        var other = [UInt8](answer(to: query))
        other[2] |= 0x08 // opcode 1
        XCTAssertNil(DNSProbePacket.responseID(Data(other)))
        var aaaa = [UInt8](answer(to: query))
        aaaa[12 + 22 + 1] = 28 // QTYPE AAAA
        XCTAssertNil(DNSProbePacket.responseID(Data(aaaa)))
        var two = [UInt8](answer(to: query))
        two[5] = 2 // QDCOUNT 2
        XCTAssertNil(DNSProbePacket.responseID(Data(two)))
        // A compressed question, and a question cut short.
        var compressed = Array([UInt8](answer(to: query)).prefix(12)) + [0xC0, 0x0C, 0, 1, 0, 1]
        compressed[2] |= 0x80
        XCTAssertNil(DNSProbePacket.responseID(Data(compressed)))
        XCTAssertNil(DNSProbePacket.responseID(answer(to: query).prefix(30)))
    }

    // MARK: PacketLossTracker

    func testPacingSendsAHundredASecond() {
        var tracker = PacketLossTracker(total: 1000, rate: 100, timeout: 3)
        XCTAssertEqual(tracker.takeDue(at: 20), 0..<1, "the first goes at once")
        XCTAssertEqual(tracker.takeDue(at: 20.005), 1..<1)
        XCTAssertEqual(tracker.takeDue(at: 20.0999), 1..<10)
        XCTAssertEqual(tracker.takeDue(at: 20.5), 10..<51)
        XCTAssertEqual(tracker.takeDue(at: 40), 51..<1000)
        XCTAssertEqual(tracker.takeDue(at: 41), 1000..<1000)
        XCTAssertEqual(tracker.sent, 1000)
        XCTAssertEqual(tracker.start, 20)
    }

    func testAnswersTimeoutsAndCompletion() {
        var tracker = PacketLossTracker(total: 4, rate: 100, timeout: 3)
        // One every 10 ms.
        for (index, time) in [0, 0.01, 0.02, 0.03].enumerated() {
            XCTAssertEqual(tracker.takeDue(at: time), index..<index + 1)
        }
        XCTAssertEqual(tracker.sent, 4)
        XCTAssertTrue(tracker.receive(0, at: 0.05))
        XCTAssertFalse(tracker.receive(0, at: 0.06), "a repeated answer does not count")
        XCTAssertFalse(tracker.receive(17, at: 0.06), "an unknown sequence does not count")
        XCTAssertTrue(tracker.receive(2, at: 3.0), "within 3 s of its send at 0.02")
        tracker.expire(at: 3.0)
        XCTAssertEqual(tracker.lost, 0, "3 s have not passed for packet 1")
        tracker.expire(at: 3.011)
        XCTAssertEqual(tracker.lost, 1)
        XCTAssertFalse(tracker.receive(1, at: 3.02), "lost already")
        XCTAssertFalse(tracker.receive(3, at: 3.031), "too late: lost")
        XCTAssertTrue(tracker.isComplete)
        XCTAssertEqual(tracker.received, 2)
        XCTAssertEqual(tracker.lost, 2)
        let result = tracker.result(target: "1.1.1.1:53")
        XCTAssertEqual(result.measured, 4)
        XCTAssertEqual(result.lossRatio, 0.5)
        XCTAssertEqual(result.receivedRatio, 0.5)
        XCTAssertEqual(result.medianRTTMs!, (50 + 2980) / 2, accuracy: 1e-6)
        XCTAssertEqual(result.target, "1.1.1.1:53")
        XCTAssertEqual(result.timeout, 3)
    }

    func testLossIsUnknownUntilAPacketIsMeasured() {
        var result = PacketLossResult()
        XCTAssertNil(result.lossRatio)
        XCTAssertNil(result.receivedRatio)
        XCTAssertEqual(SpeedFormat.percent(result.lossRatio), "–")
        result.sent = 10
        XCTAssertNil(result.lossRatio, "sent is not measured")
        result.received = 97
        result.lost = 3
        XCTAssertEqual(result.lossRatio!, 0.03, accuracy: 1e-12)
        XCTAssertEqual(SpeedFormat.percent(result.receivedRatio), "97%")
    }

    // MARK: SpeedTestPlan

    func testCapsByPath() {
        let standard = SpeedTestPlan.standard
        XCTAssertEqual(standard.downloadCap, 200_000_000)
        XCTAssertEqual(standard.uploadCap, 100_000_000)
        XCTAssertEqual(standard.applying(PathCost()), standard)
        for cost in [PathCost(isExpensive: true), PathCost(isConstrained: true)] {
            let limited = standard.applying(cost)
            XCTAssertEqual(limited.downloadCap, 50_000_000)
            XCTAssertEqual(limited.uploadCap, 25_000_000)
            XCTAssertTrue(limited.limitedByDataMode)
            XCTAssertEqual(limited.uploadBodySize, 25_000_000)
        }
        XCTAssertEqual(standard.uploadBodySize, 50_000_000)
        XCTAssertEqual(standard.packetTarget.label, "1.1.1.1:53")
    }

    func testPlanConstants() {
        let plan = SpeedTestPlan.standard
        XCTAssertEqual(plan.latencyRequests, 20)
        XCTAssertEqual(plan.phaseDuration, 10)
        XCTAssertEqual(plan.sampleWindow, 0.5)
        XCTAssertEqual(plan.minimumFirstSampleBytes, 64_000)
        XCTAssertEqual(plan.loadedLatencyInterval, 0.4)
        XCTAssertEqual(plan.packetCount, 1000)
        XCTAssertEqual(plan.packetRate, 100)
        XCTAssertEqual(plan.packetTimeout, 3)
        XCTAssertEqual(plan.requestTimeout, 10)
        XCTAssertEqual(SpeedTestPlan.downloadURL(bytes: 100_000).absoluteString, "https://speed.cloudflare.com/__down?bytes=100000")
        XCTAssertEqual(SpeedTestPlan.downloadURL(bytes: 0).absoluteString, "https://speed.cloudflare.com/__down?bytes=0")
        XCTAssertEqual(SpeedTestPlan.uploadURL.absoluteString, "https://speed.cloudflare.com/__up")
    }

    func testProgressRunsFromZeroToOneInPhaseOrder() {
        let phases: [SpeedTestPhase] = [.latency, .download, .upload, .packetLoss]
        var last = 0.0
        for phase in phases {
            for fraction in stride(from: 0.0, through: 1.0, by: 0.25) {
                let value = SpeedTestPlan.progress(phase, fraction: fraction)!
                XCTAssertGreaterThanOrEqual(value, last)
                last = value
            }
        }
        XCTAssertEqual(last, 1, accuracy: 1e-9)
        XCTAssertEqual(SpeedTestPlan.progress(.idle, fraction: 0.5), 0)
        XCTAssertEqual(SpeedTestPlan.progress(.finished, fraction: 0), 1)
        XCTAssertNil(SpeedTestPlan.progress(.stopped, fraction: 1))
        XCTAssertNil(SpeedTestPlan.progress(.failed("x"), fraction: 1))
        XCTAssertEqual(SpeedTestPlan.progress(.download, fraction: 7), SpeedTestPlan.progress(.download, fraction: 1))
        XCTAssertEqual(SpeedTestPlan.progress(.download, fraction: .nan), SpeedTestPlan.progress(.download, fraction: 0))
    }

    func testIdleSnapshotShowsNoValues() {
        let snapshot = SpeedTestSnapshot(throughTunnel: true)
        XCTAssertEqual(snapshot.phase, .idle)
        XCTAssertFalse(snapshot.phase.isRunning)
        XCTAssertEqual(snapshot.progress, 0)
        XCTAssertEqual(snapshot.download.plannedDuration, 10)
        XCTAssertEqual(snapshot.upload.plannedDuration, 10)
        XCTAssertNil(snapshot.download.reading)
        XCTAssertNil(snapshot.latencyMs)
        XCTAssertNil(snapshot.packetLoss.lossRatio)
        XCTAssertEqual(snapshot.packetLoss.total, 1000)
        XCTAssertTrue(snapshot.throughTunnel)
        XCTAssertTrue(SpeedTestPhase.packetLoss.isRunning)
        XCTAssertFalse(SpeedTestPhase.failed("x").isRunning)
    }

    // MARK: SpeedFormat

    func testMbpsFormat() {
        XCTAssertEqual(SpeedFormat.mbps(19.6), "19.6")
        XCTAssertEqual(SpeedFormat.mbps(5.38), "5.38")
        XCTAssertEqual(SpeedFormat.mbps(123), "123")
        XCTAssertEqual(SpeedFormat.mbps(19.64), "19.6")
        XCTAssertEqual(SpeedFormat.mbps(19.66), "19.7")
        XCTAssertEqual(SpeedFormat.mbps(19.0), "19.0")
        XCTAssertEqual(SpeedFormat.mbps(9.996), "10.0")
        XCTAssertEqual(SpeedFormat.mbps(99.96), "100")
        XCTAssertEqual(SpeedFormat.mbps(0.9996), "1.00")
        XCTAssertEqual(SpeedFormat.mbps(0.5123), "0.512")
        XCTAssertEqual(SpeedFormat.mbps(1234.4), "1234")
        XCTAssertEqual(SpeedFormat.mbps(0), "0")
        XCTAssertEqual(SpeedFormat.mbps(nil), "–")
        XCTAssertEqual(SpeedFormat.mbps(.nan), "–")
        XCTAssertEqual(SpeedFormat.mbps(-1), "–")
    }

    func testMillisecondsFormat() {
        XCTAssertEqual(SpeedFormat.milliseconds(117.3), "117")
        XCTAssertEqual(SpeedFormat.milliseconds(24.6), "24.6")
        XCTAssertEqual(SpeedFormat.milliseconds(5.5), "5.5")
        XCTAssertEqual(SpeedFormat.milliseconds(23.0), "23")
        XCTAssertEqual(SpeedFormat.milliseconds(22.96), "23")
        XCTAssertEqual(SpeedFormat.milliseconds(99.96), "100")
        XCTAssertEqual(SpeedFormat.milliseconds(0.04), "0")
        XCTAssertEqual(SpeedFormat.milliseconds(nil), "–")
        XCTAssertEqual(SpeedFormat.milliseconds(-2), "–")
    }

    func testCountPercentAndBytes() {
        XCTAssertEqual(SpeedFormat.count(1000), "1,000")
        XCTAssertEqual(SpeedFormat.count(999), "999")
        XCTAssertEqual(SpeedFormat.count(0), "0")
        XCTAssertEqual(SpeedFormat.count(1_234_567), "1,234,567")
        XCTAssertEqual(SpeedFormat.percent(0.97), "97%")
        XCTAssertEqual(SpeedFormat.percent(0), "0%")
        XCTAssertEqual(SpeedFormat.percent(1), "100%")
        XCTAssertEqual(SpeedFormat.percent(0.999), "99.9%", "a loss of 1 in 1,000 never reads 100%")
        XCTAssertEqual(SpeedFormat.percent(0.9996), "99.9%")
        XCTAssertEqual(SpeedFormat.percent(0.001), "0.1%")
        XCTAssertEqual(SpeedFormat.percent(0.0004), "0.1%")
        XCTAssertEqual(SpeedFormat.percent(nil), "–")
        XCTAssertEqual(SpeedFormat.bytes(182_400_000), "182 MB")
    }

    // MARK: RandomPayload

    func testRandomPayload() {
        XCTAssertEqual(RandomPayload.make(count: 0), Data())
        XCTAssertEqual(RandomPayload.make(count: 13).count, 13)
        let a = RandomPayload.make(count: 100_003)
        let b = RandomPayload.make(count: 100_003)
        XCTAssertEqual(a.count, 100_003)
        XCTAssertNotEqual(a, b, "a new seed each time")
        // Roughly uniform bytes: incompressible in practice.
        var counts = [Int](repeating: 0, count: 256)
        for byte in a { counts[Int(byte)] += 1 }
        XCTAssertLessThan(counts.max()!, 600)
        XCTAssertGreaterThan(counts.min()!, 200)
    }
}
