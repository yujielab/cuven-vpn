import Foundation

/// Everything one speed test is set to do (SPEC10 §2). `standard` is the product; tests shrink the
/// times to run quickly.
struct SpeedTestPlan: Equatable, Sendable {
    // Data caps (SPEC10 §2.6).
    var downloadCap: Int64 = 200_000_000
    var uploadCap: Int64 = 100_000_000
    /// The lower caps apply because the path is expensive or constrained.
    var limitedByDataMode = false

    // Latency (§2.1, §2.4).
    var latencyRequests = 20
    var loadedLatencyInterval: TimeInterval = 0.4

    // Download and upload (§2.2, §2.3).
    var phaseDuration: TimeInterval = 10
    var sampleWindow: TimeInterval = 0.5
    var minimumFirstSampleBytes: Int64 = 64_000
    var slowStart: TimeInterval = 1
    var downloadLadder = SizeLadder.download
    var uploadLadder = SizeLadder.upload

    // Packet loss (§2.5).
    var packetCount = 1000
    var packetRate: Double = 100
    var packetTimeout: TimeInterval = 3
    var packetTarget = PacketLossTarget.cloudflare
    /// How often the pacing loop wakes up; each wake sends every packet that is due.
    var packetTick: TimeInterval = 0.01

    // Requests (§2.7).
    var requestTimeout: TimeInterval = 10

    /// How often a direction's clock closes windows and moves the progress.
    var tick: TimeInterval = 0.05

    static let standard = SpeedTestPlan()

    /// Caps on an expensive or constrained path (Low Data Mode).
    static let limitedDownloadCap: Int64 = 50_000_000
    static let limitedUploadCap: Int64 = 25_000_000

    /// This plan with the caps for the current path.
    func applying(_ cost: PathCost) -> SpeedTestPlan {
        var plan = self
        plan.limitedByDataMode = cost.isLimited
        if cost.isLimited {
            plan.downloadCap = min(downloadCap, Self.limitedDownloadCap)
            plan.uploadCap = min(uploadCap, Self.limitedUploadCap)
        }
        return plan
    }

    func ladder(_ direction: SpeedDirection) -> SizeLadder {
        direction == .download ? downloadLadder : uploadLadder
    }

    func cap(_ direction: SpeedDirection) -> Int64 {
        direction == .download ? downloadCap : uploadCap
    }

    func meter(_ direction: SpeedDirection) -> DirectionMeter {
        DirectionMeter(
            duration: phaseDuration, cap: cap(direction), windowLength: sampleWindow,
            minimumFirstBytes: minimumFirstSampleBytes
        )
    }

    /// The upload body's size: the largest request the ladder and the cap allow.
    var uploadBodySize: Int {
        Int(min(Int64(uploadLadder.largest), uploadCap))
    }

    // MARK: Progress

    /// Each phase's share of the ring, in order: latency, download, upload, packet loss.
    static let progressWeights: [Double] = [0.08, 0.36, 0.36, 0.20]

    /// Overall progress, 0 to 1, with `fraction` (0 to 1) of `phase` done. nil for stopped and
    /// failed, which keep the progress they had.
    static func progress(_ phase: SpeedTestPhase, fraction: Double) -> Double? {
        let index: Int
        switch phase {
        case .idle, .relay: return 0
        case .finished: return 1
        case .stopped, .failed: return nil
        case .latency: index = 0
        case .download: index = 1
        case .upload: index = 2
        case .packetLoss: index = 3
        }
        let before = progressWeights[..<index].reduce(0, +)
        let share = progressWeights[index] * min(max(fraction.isFinite ? fraction : 0, 0), 1)
        return min(1, before + share)
    }

    /// The share of the ring a relay segment takes when the test has one (about 21 s of about
    /// 56 s); the Cloudflare phases share the rest in their usual proportions.
    static let relayShare = 0.35

    /// Overall progress of a test that starts with the relay segment: `fraction` of the segment's
    /// share while it runs, then the Cloudflare progress scaled from `relayEnd`, the progress the
    /// segment actually reached, to 1. A segment that ends at its first request (an older relay,
    /// busy, over budget) therefore costs the ring nothing instead of a jump with nothing measured.
    static func progress(_ phase: SpeedTestPhase, fraction: Double, withRelay: Bool,
                         relayEnd: Double = relayShare) -> Double? {
        guard withRelay else { return progress(phase, fraction: fraction) }
        if phase == .relay {
            return relayShare * min(max(fraction.isFinite ? fraction : 0, 0), 1)
        }
        guard let base = progress(phase, fraction: fraction) else { return nil }
        let start = min(max(relayEnd.isFinite ? relayEnd : 0, 0), relayShare)
        return phase == .idle ? 0 : start + (1 - start) * base
    }

    // MARK: Endpoints

    static let host = "speed.cloudflare.com"

    /// `GET https://speed.cloudflare.com/__down?bytes=N`
    static func downloadURL(bytes: Int) -> URL {
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        components.path = "/__down"
        components.queryItems = [URLQueryItem(name: "bytes", value: String(max(0, bytes)))]
        return components.url!
    }

    /// `POST https://speed.cloudflare.com/__up`
    static let uploadURL = URL(string: "https://\(host)/__up")!
}

/// The cost of the current path, from NWPathMonitor.
struct PathCost: Equatable, Sendable {
    var isExpensive = false
    var isConstrained = false

    var isLimited: Bool { isExpensive || isConstrained }
}

/// Where the 1,000 DNS queries go.
struct PacketLossTarget: Equatable, Sendable {
    var host: String
    var port: UInt16

    static let cloudflare = PacketLossTarget(host: "1.1.1.1", port: 53)

    /// 「1.1.1.1:53」
    var label: String { "\(host):\(port)" }
}
