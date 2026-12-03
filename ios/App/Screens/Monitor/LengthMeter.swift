import Foundation

// 诊断 lines of 报文大小整形 (DESIGN12 U1 and U10, shape handoff): the provable channel's version and
// budget, and the on-device length-uncertainty meter. Only the meter's scalars cross IPC; nothing is
// kept after the tunnel closes. Foundation only, so the Linux XCTests run it.

/// `meter.Meter.Estimate()` as the extension reports it.
struct LengthMeterReading: Decodable, Equatable, Sendable {
    /// Envelopes counted.
    var n: Int64
    /// Bits of length uncertainty with the channel, as an interval.
    var wireLow: Double
    var wireHigh: Double
    /// The same for default padding.
    var defaultLow: Double
    var defaultHigh: Double
    /// Fewer envelopes than the meter needs: show the count only.
    var shown: Bool
}

/// The channel the shaper runs (`ChannelVersion` and friends of the stats).
struct ShaperChannelStatus: Decodable, Equatable, Sendable {
    /// 「内置 v2 · 1721a449」 or 「模块 v2 · …」.
    var version: String
    /// Draws refused because the padding budget was empty.
    var budgetEmpty: Int64
    /// "builtin" or "module"; "" while no provable shaper runs (before start, after a failed start).
    /// Never a fallback: a table that cannot load fails the connection.
    var model: String
}

enum LengthMeterText {
    /// The meter needs this many envelopes before it shows an interval.
    static let minimumEnvelopes: Int64 = 10_000
    /// The meter's true-length classes (a constant of the meter, not a reading).
    static let lengthClasses = 12

    /// The 诊断 rows show only while a provable shaper runs (decide's Stats: ShaperModel != "").
    static func visible(model: String) -> Bool { !model.isEmpty }

    /// 「本次连接：长度不确定性 1.7–1.8 比特（默认填充 1.4–1.4）· 12 级长度」, or
    /// 「统计中（已计 N 个封装）」 before enough envelopes.
    static func line(_ reading: LengthMeterReading) -> String {
        guard reading.shown, reading.n >= minimumEnvelopes else {
            return "统计中（已计 \(reading.n) 个封装）"
        }
        return "本次连接：长度不确定性 \(range(reading.wireLow, reading.wireHigh)) 比特（默认填充 \(range(reading.defaultLow, reading.defaultHigh))）"
            + "· \(lengthClasses) 级长度"
    }

    static let footnote = "仅为本机统计，不代表对抗真实识别系统的效果"

    /// 「整形表：内置 v2 · 1721a449」 and, when the budget ran out, 「· 预算用尽 3 次」.
    static func channel(_ status: ShaperChannelStatus) -> String {
        var text = "整形表：\(status.version)"
        if status.budgetEmpty > 0 { text += " · 预算用尽 \(status.budgetEmpty) 次" }
        return text
    }

    /// One decimal, without a sign or exponent; non-finite as 「–」.
    static func bits(_ value: Double) -> String {
        guard value.isFinite, value >= 0 else { return "–" }
        return String(format: "%.1f", value)
    }

    static func range(_ low: Double, _ high: Double) -> String {
        let a = bits(low), b = bits(high)
        return a == b ? a : "\(a)–\(b)"
    }
}
