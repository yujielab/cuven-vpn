import Foundation

// The contract between the speed test engine and its UI (SPEC10 §2), verbatim. The engine branch
// writes the same file; the integrator keeps one copy. Foundation only, so the Linux XCTests can
// compile it.

enum SpeedTestPhase: Equatable, Sendable { case idle, latency, download, upload, packetLoss, finished, stopped, failed(String) }
struct SpeedSample: Equatable, Sendable { var time: TimeInterval; var mbps: Double }   // time since the phase's first byte
struct SpeedDirectionResult: Equatable, Sendable {
    var samples: [SpeedSample] = []
    var reading: Double? = nil          // what the big number shows
    var p90: Double? = nil              // nil until >= 5 samples
    var loadedLatencyMs: Double? = nil
    var loadedJitterMs: Double? = nil
    var plannedDuration: TimeInterval   // fixed x-domain of the chart
}
struct PacketLossResult: Equatable, Sendable {
    var total: Int = 1000; var sent: Int = 0; var received: Int = 0; var lost: Int = 0
    var measured: Int { received + lost }
    var lossRatio: Double? { measured == 0 ? nil : Double(lost) / Double(measured) }
    var medianRTTMs: Double? = nil
    var target: String = "1.1.1.1:53"
}
struct SpeedTestSnapshot: Equatable, Sendable {
    var phase: SpeedTestPhase = .idle
    var progress: Double = 0
    var latencyMs: Double? = nil
    var jitterMs: Double? = nil
    var download: SpeedDirectionResult
    var upload: SpeedDirectionResult
    var packetLoss = PacketLossResult()
    var bytesUsed: Int64 = 0
    var limitedByDataMode = false
    var throughTunnel: Bool
}
