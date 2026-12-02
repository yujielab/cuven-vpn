import Foundation

/// The request sizes of one direction (SPEC10 §2.2–2.3). Requests are sequential; after one
/// finishes in under `stepUpBelow` seconds the next is one step larger, otherwise the size stays.
/// It steps down only when the server refuses a size (`refuse`), and then never goes back up.
struct SizeLadder: Equatable, Sendable {
    /// Bytes per request, smallest first (decimal units, as speed.cloudflare.com uses).
    let steps: [Int]
    let stepUpBelow: TimeInterval
    private(set) var index = 0
    /// The highest step allowed; lowered by `refuse`.
    private(set) var ceiling: Int

    static let download = SizeLadder(steps: [100_000, 1_000_000, 10_000_000, 25_000_000, 100_000_000])
    static let upload = SizeLadder(steps: [100_000, 1_000_000, 10_000_000, 25_000_000, 50_000_000])

    init(steps: [Int], stepUpBelow: TimeInterval = 1.5) {
        precondition(!steps.isEmpty && steps.allSatisfy { $0 > 0 })
        self.steps = steps
        self.stepUpBelow = stepUpBelow
        ceiling = steps.count - 1
    }

    var current: Int { steps[index] }
    var largest: Int { steps.max() ?? 0 }

    /// The next request's size with `remaining` bytes left under the data cap: the current step,
    /// or less near the cap. nil when nothing is left.
    func nextSize(remaining: Int64) -> Int? {
        guard remaining > 0 else { return nil }
        return Int(min(Int64(current), remaining))
    }

    /// A request finished after `duration` seconds.
    mutating func record(duration: TimeInterval) {
        if duration < stepUpBelow && index < ceiling {
            index += 1
        }
    }

    /// The server refused the current size (speed.cloudflare.com answers 403 to some large sizes
    /// from some networks): the ladder goes one step down and stays at or below it. Returns false
    /// when there is no smaller step.
    mutating func refuse() -> Bool {
        guard index > 0 else { return false }
        index -= 1
        ceiling = index
        return true
    }
}
