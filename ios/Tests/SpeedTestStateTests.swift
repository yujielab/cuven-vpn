import Foundation
import XCTest
@testable import Cuven

/// 测速's working state (SpeedTestState.swift): when values appear, the phases' order and
/// progress, the data caps, packet loss, and what stopping or failing keeps. Pure; times are
/// passed in.
final class SpeedTestStateTests: XCTestCase {
    private func state(plan: SpeedTestPlan = .standard, throughTunnel: Bool = true) -> SpeedTestState {
        SpeedTestState(run: 3, throughTunnel: throughTunnel, plan: plan)
    }

    func testStartsInTheLatencyPhaseWithNothingShown() {
        let state = state()
        XCTAssertEqual(state.snapshot.phase, .latency)
        XCTAssertEqual(state.snapshot.run, 3)
        XCTAssertEqual(state.snapshot.progress, 0)
        XCTAssertTrue(state.snapshot.throughTunnel)
        XCTAssertNil(state.snapshot.latencyMs)
        XCTAssertEqual(state.snapshot.packetLoss.target, "1.1.1.1:53")
        XCTAssertEqual(state.snapshot.packetLoss.total, 1000)
        XCTAssertFalse(state.isClosed)
    }

    func testLatencyAppearsWhenThePhaseEnds() {
        var state = state()
        state.recordLatency(nil) // the first request: connection setup
        for ms in [20.0, 24, 22, 30] {
            state.recordLatency(ms)
        }
        XCTAssertNil(state.snapshot.latencyMs, "not before the phase ends")
        XCTAssertEqual(state.snapshot.progress, SpeedTestPlan.progress(.latency, fraction: 5.0 / 20)!, accuracy: 1e-12)
        state.endLatency()
        XCTAssertEqual(state.snapshot.latencyMs, 23)
        XCTAssertEqual(state.snapshot.jitterMs!, (4 + 2 + 8) / 3.0, accuracy: 1e-12)
    }

    func testDownloadSamplesReadingAndLoadedLatency() {
        var state = state()
        state.endLatency()
        state.beginDirection(.download)
        XCTAssertEqual(state.snapshot.phase, .download)
        XCTAssertEqual(state.snapshot.progress, SpeedTestPlan.progress(.download, fraction: 0)!, accuracy: 1e-12)
        XCTAssertFalse(state.meterBegun)
        // 1.25 MB every 0.1 s = 100 Mbps, then a stall from 3 s on.
        for step in 0..<30 {
            XCTAssertFalse(state.recordBytes(1_250_000, at: 10 + Double(step) * 0.1))
        }
        XCTAssertTrue(state.meterBegun)
        state.recordLoadedLatency(80)
        state.recordLoadedLatency(90)
        state.recordLoadedLatency(85)
        XCTAssertEqual(state.snapshot.download.samples.count, 5)
        XCTAssertEqual(state.snapshot.download.reading!, 100, accuracy: 1e-6)
        XCTAssertEqual(state.snapshot.download.p90!, 100, accuracy: 1e-6)
        XCTAssertNil(state.snapshot.download.loadedLatencyMs, "loaded latency shows when the phase ends")
        XCTAssertEqual(state.snapshot.bytesUsed, 30 * 1_250_000)
        // The clock closes the stalled windows (0 Mbps) and ends the phase 10 s after the first byte.
        XCTAssertFalse(state.tick(at: 15))
        XCTAssertEqual(state.snapshot.download.samples.count, 10)
        XCTAssertEqual(state.snapshot.download.samples.last!.mbps, 0)
        XCTAssertTrue(state.tick(at: 20.01))
        XCTAssertTrue(state.meterDone)
        XCTAssertEqual(state.snapshot.download.samples.count, 20)
        XCTAssertEqual(state.snapshot.download.samples.last!.time, 10, accuracy: 1e-9)
        XCTAssertEqual(state.snapshot.progress, SpeedTestPlan.progress(.download, fraction: 1)!, accuracy: 1e-12)
        state.endDirection()
        // Final: the p90 of the samples after the first second (four of 100 Mbps, fourteen of 0).
        let settled = state.snapshot.download.samples.filter { $0.time > 1 }.map(\.mbps)
        XCTAssertEqual(state.snapshot.download.reading!, SpeedStats.p90(settled)!, accuracy: 1e-9)
        XCTAssertEqual(state.snapshot.download.p90, state.snapshot.download.reading)
        XCTAssertEqual(state.snapshot.download.loadedLatencyMs, 85)
        XCTAssertEqual(state.snapshot.download.loadedJitterMs, 7.5)
        XCTAssertNil(state.snapshot.upload.reading)
    }

    func testTheCapEndsADirection() {
        var plan = SpeedTestPlan.standard
        plan.uploadCap = 3_000_000
        var state = state(plan: plan)
        state.beginDirection(.upload)
        XCTAssertEqual(state.meterRemaining, 3_000_000)
        XCTAssertFalse(state.recordBytes(1_000_000, at: 1))
        XCTAssertFalse(state.recordBytes(1_000_000, at: 1.6))
        XCTAssertEqual(state.meterRemaining, 1_000_000)
        XCTAssertTrue(state.recordBytes(1_000_000, at: 2.2))
        XCTAssertEqual(state.meterRemaining, 0)
        XCTAssertEqual(state.snapshot.progress, SpeedTestPlan.progress(.upload, fraction: 1)!, accuracy: 1e-12)
        state.endDirection()
        XCTAssertNotNil(state.snapshot.upload.reading)
        XCTAssertNil(state.snapshot.upload.loadedLatencyMs, "no round trips were measured")
    }

    func testLimitedPathLowersTheCaps() {
        var state = state()
        state.applyPathCost(PathCost(isConstrained: true))
        XCTAssertTrue(state.snapshot.limitedByDataMode)
        XCTAssertEqual(state.plan.downloadCap, 50_000_000)
        state.beginDirection(.download)
        XCTAssertEqual(state.meterRemaining, 50_000_000)
    }

    func testPacketLossPacingAnswersAndProgress() {
        var plan = SpeedTestPlan.standard
        plan.packetCount = 10
        var state = state(plan: plan)
        state.beginPacketLoss()
        XCTAssertEqual(state.snapshot.phase, .packetLoss)
        XCTAssertEqual(state.duePackets(at: 5), 0..<1)
        XCTAssertEqual(state.duePackets(at: 5.095), 1..<10)
        XCTAssertEqual(state.snapshot.packetLoss.sent, 10)
        XCTAssertNil(state.snapshot.packetLoss.lossRatio, "nothing measured yet")
        let querySize = Int64(DNSProbePacket.query(id: 0).count)
        XCTAssertEqual(state.snapshot.bytesUsed, 10 * querySize)
        for sequence in 0..<9 {
            state.recordAnswer(sequence: sequence, size: 50, at: 5.2)
        }
        state.recordAnswer(sequence: nil, size: 40, at: 5.2) // not an answer to us: data only
        XCTAssertEqual(state.snapshot.packetLoss.received, 9)
        XCTAssertEqual(state.snapshot.packetLoss.lossRatio, 0)
        XCTAssertEqual(state.snapshot.bytesUsed, 10 * querySize + 9 * 50 + 40)
        XCTAssertFalse(state.packetLossComplete)
        XCTAssertEqual(state.duePackets(at: 8.2), 10..<10)
        XCTAssertTrue(state.packetLossComplete, "packet 9 timed out")
        XCTAssertEqual(state.snapshot.packetLoss.lost, 1)
        XCTAssertEqual(state.snapshot.packetLoss.measured, 10)
        XCTAssertEqual(state.snapshot.packetLoss.lossRatio!, 0.1, accuracy: 1e-12)
        XCTAssertNotNil(state.snapshot.packetLoss.medianRTTMs)
        XCTAssertEqual(state.snapshot.progress, 1, accuracy: 1e-9)
        state.finish()
        XCTAssertEqual(state.snapshot.phase, .finished)
        XCTAssertEqual(state.snapshot.progress, 1)
        XCTAssertTrue(state.isClosed)
    }

    func testSkippedPacketLossSaysWhy() {
        var state = state()
        state.skipPacketLoss(reason: SpeedTestRunner.plainDNSBlockedReason)
        state.finish()
        XCTAssertEqual(state.snapshot.packetLoss.unavailableReason, SpeedTestRunner.plainDNSBlockedReason)
        XCTAssertNil(state.snapshot.packetLoss.lossRatio)
        XCTAssertEqual(state.snapshot.phase, .finished)
    }

    func testStopDuringLatencyKeepsTheSamplesSoFar() {
        var state = state()
        state.recordLatency(nil)
        state.recordLatency(40)
        state.recordLatency(50)
        let progress = state.snapshot.progress
        state.close(failure: nil)
        XCTAssertEqual(state.snapshot.phase, .stopped)
        XCTAssertEqual(state.snapshot.latencyMs, 45)
        XCTAssertEqual(state.snapshot.jitterMs, 10)
        XCTAssertEqual(state.snapshot.progress, progress, "the ring keeps where it was")
        // Nothing moves after a stop.
        let stopped = state.snapshot
        state.recordLatency(10)
        state.endLatency()
        state.beginDirection(.download)
        state.recordBytes(1_000_000, at: 1)
        state.finish()
        state.close(failure: "x")
        XCTAssertEqual(state.snapshot, stopped)
    }

    func testFailureDuringUploadKeepsDownloadAndPartialUpload() {
        var state = state()
        state.recordLatency(nil)
        state.recordLatency(30)
        state.endLatency()
        state.beginDirection(.download)
        for step in 0..<25 {
            state.recordBytes(500_000, at: Double(step) * 0.1)
        }
        state.tick(at: 10.5)
        state.endDirection()
        let download = state.snapshot.download
        state.beginDirection(.upload)
        for step in 0..<12 {
            state.recordBytes(100_000, at: 20 + Double(step) * 0.1)
        }
        state.recordLoadedLatency(200)
        let reading = state.snapshot.upload.reading
        XCTAssertNotNil(reading)
        state.close(failure: SpeedTestError.unreachable.message)
        XCTAssertEqual(state.snapshot.phase, .failed("无法连接测速服务器"))
        XCTAssertEqual(state.snapshot.download, download)
        XCTAssertEqual(state.snapshot.latencyMs, 30)
        XCTAssertEqual(state.snapshot.upload.reading, reading, "the live reading stays as it was")
        XCTAssertEqual(state.snapshot.upload.loadedLatencyMs, 200, "loaded latency so far is shown")
        XCTAssertNil(state.snapshot.packetLoss.lossRatio)
    }

    func testRecorderIsTheStateBehindALock() {
        let recorder = SpeedTestRecorder(state())
        recorder.update { $0.recordLatency(nil) }
        recorder.update { $0.recordLatency(12) }
        recorder.update { $0.endLatency() }
        XCTAssertEqual(recorder.snapshot.latencyMs, 12)
        XCTAssertEqual(recorder.read(\.plan), .standard)
        // Concurrent writers: every byte is counted once.
        recorder.update { $0.beginDirection(.download) }
        DispatchQueue.concurrentPerform(iterations: 100) { index in
            recorder.update { _ = $0.recordBytes(1000, at: 1 + Double(index) * 0.001) }
        }
        XCTAssertEqual(recorder.snapshot.bytesUsed, 100_000)
    }
}
