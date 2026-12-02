import Foundation

// The contract between the speed test engine and 测速 (SPEC10 §2). Foundation only: these values
// are pure, compared by value, and live in memory only.

/// Where a speed test is. The order is the relay segment (SPEC11 §5, only through a Cuven Solomon
/// HTTPS relay), latency, download, upload, packet loss.
enum SpeedTestPhase: Equatable, Sendable {
    case idle, relay, latency, download, upload, packetLoss, finished, stopped
    /// The test ended early; the message is Chinese UI text, such as 「无法连接测速服务器」.
    case failed(String)

    /// A measurement is in progress.
    var isRunning: Bool {
        switch self {
        case .relay, .latency, .download, .upload, .packetLoss: true
        case .idle, .finished, .stopped, .failed: false
        }
    }
}

/// One throughput sample: the rate over one window.
struct SpeedSample: Equatable, Sendable {
    /// Seconds since the phase's first byte, at the end of the window.
    var time: TimeInterval
    var mbps: Double
}

/// Download or upload.
enum SpeedDirection: Equatable, Sendable {
    case download, upload
}

struct SpeedDirectionResult: Equatable, Sendable {
    var samples: [SpeedSample] = []
    /// What the big number shows: the latest sample until there are 3, then the p90 of the samples
    /// so far; once the phase ends, the final value (`SpeedStats.finalReading`).
    var reading: Double? = nil
    /// The 「第 90 百分位」 line; nil until there are at least 5 samples. Equal to `reading` then.
    var p90: Double? = nil
    /// Median round trip while this direction was loaded, and the jitter of those round trips.
    /// Set when the phase ends (or the test stops during it).
    var loadedLatencyMs: Double? = nil
    var loadedJitterMs: Double? = nil
    /// The fixed x-domain of the chart: the phase's transfer time.
    var plannedDuration: TimeInterval
}

struct PacketLossResult: Equatable, Sendable {
    var total: Int = 1000
    var sent: Int = 0
    var received: Int = 0
    /// Timed out: no matching answer within `timeout`.
    var lost: Int = 0
    /// Received plus timed out; drives 「(n/1,000)」.
    var measured: Int { received + lost }
    /// Lost share of the measured packets; nil (shown as 「–」) until one is measured.
    var lossRatio: Double? { measured == 0 ? nil : Double(lost) / Double(measured) }
    /// Received share of the measured packets, for the green part of the bar.
    var receivedRatio: Double? { measured == 0 ? nil : Double(received) / Double(measured) }
    var medianRTTMs: Double? = nil
    var target: String = "1.1.1.1:53"
    /// How long a query may wait for its answer before it counts as lost (「超时 3 秒」).
    var timeout: TimeInterval = 3
    /// Why packet loss was not measured in this test (Chinese UI text); nil when it was, or has not
    /// started.
    var unavailableReason: String? = nil
}

struct SpeedTestSnapshot: Equatable, Sendable {
    var phase: SpeedTestPhase = .idle
    /// 0 to 1 over the four phases, for the ring.
    var progress: Double = 0
    /// Idle round trip (median) and jitter, set when the latency phase ends.
    var latencyMs: Double? = nil
    var jitterMs: Double? = nil
    var download: SpeedDirectionResult
    var upload: SpeedDirectionResult
    var packetLoss = PacketLossResult()
    /// Payload bytes this test sent and received (「本次测速用量」).
    var bytesUsed: Int64 = 0
    /// The path was expensive or constrained (Low Data Mode), so the lower data caps applied.
    var limitedByDataMode = false
    var throughTunnel: Bool
    /// Counts the tests started by the model; a new value means a new run, for transitions.
    var run: Int = 0
    /// The phone → relay segment (SPEC11 §5); nil when the test has none (Hysteria 2, the raw UDP
    /// relay, disconnected), so 主屏幕 shows no line for it, and also until the segment has a value
    /// or a definite outcome, so no line of dashes flashes before 「更新服务器后可测到中继的速度」.
    var relay: RelaySegmentResult? = nil
    /// The download or upload ran to its end (by time or at its cap), so its reading is final. A
    /// stop or a failure during the phase never sets it.
    var downloadComplete = false
    var uploadComplete = false
}

extension SpeedTestSnapshot {
    /// The state before any test: empty charts, every value 「–」.
    init(throughTunnel: Bool, plannedDuration: TimeInterval = SpeedTestPlan.standard.phaseDuration) {
        self.init(
            download: SpeedDirectionResult(plannedDuration: plannedDuration),
            upload: SpeedDirectionResult(plannedDuration: plannedDuration),
            throughTunnel: throughTunnel
        )
    }
}

extension SpeedDirectionResult {
    /// Adds the samples of windows that closed and updates the live reading and the p90 line.
    mutating func append(_ new: [SpeedSample]) {
        guard !new.isEmpty else { return }
        samples += new
        reading = SpeedStats.liveReading(samples)
        p90 = samples.count >= SpeedStats.samplesForLine ? reading : nil
    }

    /// The phase ended: the reading becomes the final value, and the line follows it.
    mutating func finish(slowStart: TimeInterval) {
        reading = SpeedStats.finalReading(samples, slowStart: slowStart)
        p90 = samples.count >= SpeedStats.samplesForLine ? reading : nil
    }
}
