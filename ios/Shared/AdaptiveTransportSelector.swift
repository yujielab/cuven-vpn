import Foundation

/// Chooses between the two smart-mode transports with Beta-Bernoulli Thompson sampling.
///
/// Each transport keeps a success and a failure count. Every recorded outcome first multiplies all
/// counts by `decay`, so old results fade and a blocked transport is tried again later. Only these
/// counts are stored: no addresses, hosts or times.
struct AdaptiveTransportSelector {
    struct Outcomes: Equatable {
        var successes: Double
        var failures: Double

        static let zero = Outcomes(successes: 0, failures: 0)
    }

    static let storageKey = "AdaptiveTransportOutcomes"
    static let decay = 0.9
    /// With decay 0.9 a count converges to 10; larger stored values are clamped.
    static let maximumCount = 10.0

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    func outcomes(for transport: VPNTransport) -> Outcomes {
        loadAll()[transport] ?? Outcomes.zero
    }

    func record(success: Bool, for transport: VPNTransport) {
        let previous = loadAll()
        var stored: [String: [Double]] = [:]
        for candidate in VPNTransport.allCases {
            var outcomes = previous[candidate] ?? Outcomes.zero
            outcomes.successes *= Self.decay
            outcomes.failures *= Self.decay
            if candidate == transport {
                if success {
                    outcomes.successes += 1
                } else {
                    outcomes.failures += 1
                }
            }
            stored[candidate.rawValue] = [outcomes.successes, outcomes.failures]
        }
        defaults.set(stored, forKey: Self.storageKey)
    }

    func choose(from candidates: [VPNTransport]) -> VPNTransport? {
        var generator = SystemRandomNumberGenerator()
        return choose(from: candidates, using: &generator)
    }

    func choose<Generator: RandomNumberGenerator>(
        from candidates: [VPNTransport],
        using generator: inout Generator
    ) -> VPNTransport? {
        let all = loadAll()
        var best: (transport: VPNTransport, sample: Double)?
        for candidate in candidates {
            let outcomes = all[candidate] ?? Outcomes.zero
            let sample = Self.sampleBeta(
                alpha: 1 + outcomes.successes, beta: 1 + outcomes.failures, using: &generator
            )
            if let current = best, current.sample >= sample { continue }
            best = (candidate, sample)
        }
        return best?.transport
    }

    private func loadAll() -> [VPNTransport: Outcomes] {
        guard let stored = defaults.dictionary(forKey: Self.storageKey) else { return [:] }
        var all: [VPNTransport: Outcomes] = [:]
        for (key, value) in stored {
            guard let transport = VPNTransport(rawValue: key), let counts = value as? [Double], counts.count == 2,
                  counts.allSatisfy({ $0.isFinite }) else {
                continue
            }
            all[transport] = Outcomes(
                successes: min(max(counts[0], 0), Self.maximumCount),
                failures: min(max(counts[1], 0), Self.maximumCount)
            )
        }
        return all
    }

    /// Beta(alpha, beta) as X / (X + Y) with X ~ Gamma(alpha) and Y ~ Gamma(beta).
    static func sampleBeta<Generator: RandomNumberGenerator>(
        alpha: Double,
        beta: Double,
        using generator: inout Generator
    ) -> Double {
        let x = sampleGamma(shape: alpha, using: &generator)
        let y = sampleGamma(shape: beta, using: &generator)
        let total = x + y
        return total > 0 ? x / total : 0.5
    }

    /// Marsaglia and Tsang's method, valid for shape >= 1 (the prior keeps every shape there).
    static func sampleGamma<Generator: RandomNumberGenerator>(
        shape: Double,
        using generator: inout Generator
    ) -> Double {
        let d = max(shape, 1) - 1.0 / 3.0
        let c = 1.0 / (9.0 * d).squareRoot()
        for _ in 0..<64 {
            var x = 0.0
            var v = 0.0
            repeat {
                x = sampleNormal(using: &generator)
                v = 1.0 + c * x
            } while v <= 0
            v = v * v * v
            // In (0, 1], so the logarithm is finite.
            let u = 1.0 - Double.random(in: 0..<1, using: &generator)
            let squared = x * x
            if u < 1.0 - 0.0331 * squared * squared {
                return d * v
            }
            if log(u) < 0.5 * squared + d * (1.0 - v + log(v)) {
                return d * v
            }
        }
        // Each round accepts with probability above 0.95, so this is not reached in practice.
        return max(shape, 1)
    }

    private static func sampleNormal<Generator: RandomNumberGenerator>(using generator: inout Generator) -> Double {
        let u1 = 1.0 - Double.random(in: 0..<1, using: &generator)
        let u2 = Double.random(in: 0..<1, using: &generator)
        return (-2.0 * log(u1)).squareRoot() * cos(2.0 * Double.pi * u2)
    }
}
