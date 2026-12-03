import Foundation

/// Bytes and their arrival times → throughput samples (SPEC10 §2.2). Pure: the caller passes a
/// monotonic clock time with every call.
///
/// Time zero is the first byte. The first sample covers the transfer from there until at least
/// `windowLength` seconds and `minimumFirstBytes` bytes have passed; every later sample covers one
/// window of `windowLength` seconds. Windows close exactly at their end: bytes that arrive at or
/// after a window's end belong to the next one, so a late clock tick never moves bytes between
/// samples. A window without bytes (a stall) is a sample of 0 Mbps.
struct ThroughputWindow: Equatable, Sendable {
    let windowLength: TimeInterval
    let minimumFirstBytes: Int64
    /// The shortest share of a window that still makes a sample when the phase ends before the
    /// first sample (such as a cap reached within half a second on a very fast path): 0.1 s of a
    /// 0.5 s window.
    static let shortestFirstShare = 0.2

    /// Clock time of the first byte; nil before it.
    private(set) var origin: TimeInterval?
    private(set) var totalBytes: Int64 = 0
    /// The open window, in seconds since `origin`.
    private var windowStart: TimeInterval = 0
    private var windowBytes: Int64 = 0
    private var firstEmitted = false
    /// The latest time seen, since `origin`; time never runs backwards.
    private var latest: TimeInterval = 0

    init(windowLength: TimeInterval = 0.5, minimumFirstBytes: Int64 = 64_000) {
        self.windowLength = windowLength
        self.minimumFirstBytes = minimumFirstBytes
    }

    /// Seconds since the first byte; 0 before it.
    func elapsed(at now: TimeInterval) -> TimeInterval {
        guard let origin else { return 0 }
        return max(latest, now - origin)
    }

    /// Records `bytes` that arrived at `now`. Returns the samples of the windows that closed.
    mutating func record(_ bytes: Int64, at now: TimeInterval) -> [SpeedSample] {
        guard bytes > 0 else { return advance(to: now) }
        guard origin != nil else {
            origin = now
            totalBytes = bytes
            windowBytes = bytes
            return []
        }
        let time = moveClock(to: now)
        var samples = close(upTo: time)
        windowBytes += bytes
        totalBytes += bytes
        if !firstEmitted && time >= windowLength && windowBytes >= minimumFirstBytes {
            // The bytes reached the minimum after the first half second: the first sample ends here.
            samples.append(emit(until: time))
        }
        return samples
    }

    /// Closes the windows that ended by `now`.
    mutating func advance(to now: TimeInterval) -> [SpeedSample] {
        guard origin != nil else { return [] }
        return close(upTo: moveClock(to: now))
    }

    /// The phase ends at `now`: closes the windows that ended, then the open one when it covers at
    /// least half a window (before the first sample: when it has bytes and covers
    /// `shortestFirstShare` of a window).
    mutating func finish(at now: TimeInterval) -> [SpeedSample] {
        guard origin != nil else { return [] }
        let time = moveClock(to: now)
        var samples = close(upTo: time)
        let span = time - windowStart
        let long = firstEmitted
            ? span >= windowLength / 2
            : windowBytes > 0 && span >= windowLength * Self.shortestFirstShare
        if long {
            samples.append(emit(until: time))
        }
        return samples
    }

    private mutating func moveClock(to now: TimeInterval) -> TimeInterval {
        guard let origin else { return 0 }
        latest = max(latest, now - origin)
        return latest
    }

    private mutating func close(upTo time: TimeInterval) -> [SpeedSample] {
        var samples: [SpeedSample] = []
        if !firstEmitted {
            // Every byte so far arrived before `time`. If they already reached the minimum, they
            // did so within the first window (`record` closes it otherwise), so it ends on time.
            guard time >= windowLength, windowBytes >= minimumFirstBytes else { return samples }
            samples.append(emit(until: windowLength))
        }
        while time >= windowStart + windowLength {
            samples.append(emit(until: windowStart + windowLength))
        }
        return samples
    }

    private mutating func emit(until end: TimeInterval) -> SpeedSample {
        let span = end - windowStart
        let mbps = span > 0 ? Double(windowBytes) * 8 / span / 1_000_000 : 0
        windowStart = end
        windowBytes = 0
        firstEmitted = true
        return SpeedSample(time: end, mbps: mbps)
    }
}

/// One direction's transfer (SPEC10 §2.2–2.3): counts payload bytes against the data cap, turns
/// them into samples, and says when the phase is over: `duration` seconds after the first byte,
/// or at the cap. Bytes that arrive after that still count toward the data used.
struct DirectionMeter: Equatable, Sendable {
    let duration: TimeInterval
    let cap: Int64
    private(set) var window: ThroughputWindow
    /// Every payload byte counted, including those after the end.
    private(set) var bytes: Int64 = 0
    private(set) var isDone = false

    init(duration: TimeInterval, cap: Int64, windowLength: TimeInterval, minimumFirstBytes: Int64) {
        self.duration = duration
        self.cap = cap
        window = ThroughputWindow(windowLength: windowLength, minimumFirstBytes: minimumFirstBytes)
    }

    /// Bytes left under the cap.
    var remaining: Int64 { max(0, cap - bytes) }

    /// How far the phase is, 0 to 1: by time since the first byte or by the cap, whichever is
    /// further.
    func fraction(at now: TimeInterval) -> Double {
        guard !isDone else { return 1 }
        let byTime = duration > 0 ? window.elapsed(at: now) / duration : 1
        let byCap = cap > 0 ? Double(bytes) / Double(cap) : 1
        return min(1, max(byTime, byCap))
    }

    /// Records bytes that arrived at `now`; returns new samples.
    mutating func record(_ count: Int64, at now: TimeInterval) -> [SpeedSample] {
        guard count > 0 else { return advance(to: now) }
        bytes += count
        guard !isDone else { return [] }
        if let end = endTime, now >= end {
            // These bytes came after the phase's end: they count as used, not as throughput.
            isDone = true
            return window.finish(at: end)
        }
        var samples = window.record(count, at: now)
        if bytes >= cap {
            isDone = true
            samples += window.finish(at: now)
        }
        return samples
    }

    /// Closes windows on the clock, and ends the phase when its time is over.
    mutating func advance(to now: TimeInterval) -> [SpeedSample] {
        guard !isDone else { return [] }
        if let end = endTime, now >= end {
            isDone = true
            return window.finish(at: end)
        }
        return window.advance(to: now)
    }

    /// Ends the phase at `now` (no request fits under the cap any more).
    mutating func finish(at now: TimeInterval) -> [SpeedSample] {
        guard !isDone else { return [] }
        isDone = true
        return window.finish(at: endTime.map { min($0, now) } ?? now)
    }

    /// Clock time at which the phase is over; nil before the first byte.
    private var endTime: TimeInterval? { window.origin.map { $0 + duration } }
}
