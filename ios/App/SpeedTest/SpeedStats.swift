import Foundation

/// The statistics of 测速 (SPEC10 §2). Pure; values that are not finite are ignored.
enum SpeedStats {
    /// Samples from which the reading is the p90 instead of the latest sample.
    static let samplesForReadingP90 = 3
    /// Samples from which the 「第 90 百分位」 line shows.
    static let samplesForLine = 5

    /// The middle value; the mean of the two middle values for an even count. nil when empty.
    static func median(_ values: [Double]) -> Double? {
        percentile(values, 0.5)
    }

    /// The 90th percentile.
    static func p90(_ values: [Double]) -> Double? {
        percentile(values, 0.9)
    }

    /// The percentile `fraction` (0...1), interpolating linearly between the closest ranks
    /// (rank = fraction × (n − 1)). nil when empty.
    static func percentile(_ values: [Double], _ fraction: Double) -> Double? {
        let sorted = values.filter(\.isFinite).sorted()
        guard !sorted.isEmpty else { return nil }
        let rank = min(max(fraction, 0), 1) * Double(sorted.count - 1)
        let lower = Int(rank.rounded(.down))
        let upper = min(lower + 1, sorted.count - 1)
        let weight = rank - Double(lower)
        return sorted[lower] + (sorted[upper] - sorted[lower]) * weight
    }

    /// The mean absolute difference between consecutive values, in their order. nil with fewer
    /// than two.
    static func jitter(_ values: [Double]) -> Double? {
        let finite = values.filter(\.isFinite)
        guard finite.count >= 2 else { return nil }
        var sum = 0.0
        for index in 1..<finite.count {
            sum += abs(finite[index] - finite[index - 1])
        }
        return sum / Double(finite.count - 1)
    }

    /// What the big number shows while a phase runs: the latest sample until there are 3, then the
    /// p90 of all samples so far.
    static func liveReading(_ samples: [SpeedSample]) -> Double? {
        guard let last = samples.last else { return nil }
        guard samples.count >= samplesForReadingP90 else { return last.mbps }
        return p90(samples.map(\.mbps))
    }

    /// The phase's result: the p90 of the samples that end after the first `slowStart` seconds
    /// (TCP slow start). When none do (a very short phase), the p90 of all samples.
    static func finalReading(_ samples: [SpeedSample], slowStart: TimeInterval) -> Double? {
        // A small tolerance, so the window that ends exactly at `slowStart` counts as inside it.
        let settled = samples.filter { $0.time > slowStart + 1e-9 }
        return p90((settled.isEmpty ? samples : settled).map(\.mbps))
    }
}
