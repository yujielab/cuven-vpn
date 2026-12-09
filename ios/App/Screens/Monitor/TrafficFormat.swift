import Foundation

/// Number formatting for 监控 (SPEC-UI §7.7). Pure and locale-independent: ASCII digits, a dot as
/// the decimal separator, round half away from zero, base-1000 units.
///
/// Sizes and rates keep at most three significant digits (CRITIQUE-UI I5), so a value always
/// fits a stat tile: 「999 KB」, 「1.00 MB」, 「12.4 MB/s」, never 「1023.4 KB/s」.
enum TrafficFormat {
    private static let byteUnits = ["B", "KB", "MB", "GB", "TB"]
    private static let rateUnits = ["B/s", "KB/s", "MB/s", "GB/s"]

    /// Bytes: 0 → ("0", "B"), 1234 → ("1.23", "KB"), 999 600 → ("1.00", "MB"). Negative → 0.
    static func bytes(_ v: Int64) -> (value: String, unit: String) {
        scaled(Double(max(0, v)), units: byteUnits)
    }

    /// Bytes per second: 999.4 → ("999", "B/s"), 1 023 400 → ("1.02", "MB/s"). Negative, NaN or
    /// infinite → 0.
    static func rate(_ bytesPerSecond: Double) -> (value: String, unit: String) {
        let value = bytesPerSecond.isFinite ? max(0, bytesPerSecond) : 0
        return scaled(value, units: rateUnits)
    }

    /// 「12.4 MB/s」: value and unit with a half-width space, for captions and chart labels.
    static func rateText(_ bytesPerSecond: Double) -> String {
        let formatted = rate(bytesPerSecond)
        return "\(formatted.value) \(formatted.unit)"
    }

    /// The units of `speed`: never bytes, so a line going idle does not flip to 「B/s」.
    static let speedUnits = ["KB/s", "MB/s", "GB/s"]

    /// A live speed for 监控, in KB/s at least: below 10 KB/s one decimal (「0」, 「0.4」, 「9.9」),
    /// then whole KB/s (「10」 … 「999」), then three significant digits in MB/s and GB/s (「1.00」,
    /// 「12.4」, 「124」). The value never has more than four characters below 10 000 GB/s.
    /// Negative, NaN or infinite → 「0」.
    static func speed(_ bytesPerSecond: Double) -> (value: String, unit: String) {
        let kilobytes = (bytesPerSecond.isFinite ? max(0, bytesPerSecond) : 0) / 1000
        let tenths = round(kilobytes, decimals: 1)
        if tenths < 10 {
            return (tenths == 0 ? "0" : fixed(tenths, decimals: 1), speedUnits[0])
        }
        let whole = kilobytes.rounded(.toNearestOrAwayFromZero)
        if whole < 1000 {
            return (fixed(whole, decimals: 0), speedUnits[0])
        }
        var value = kilobytes / 1000
        var index = 1
        while true {
            let (text, rounded) = significant(value)
            if rounded >= 1000, index < speedUnits.count - 1 {
                value /= 1000
                index += 1
                continue
            }
            return (text, speedUnits[index])
        }
    }

    /// 「12.4 MB/s」.
    static func speedText(_ bytesPerSecond: Double) -> String {
        let formatted = speed(bytesPerSecond)
        return "\(formatted.value) \(formatted.unit)"
    }

    /// 「1.02 GB」.
    static func bytesText(_ v: Int64) -> String {
        let formatted = bytes(v)
        return "\(formatted.value) \(formatted.unit)"
    }

    /// 「H:MM:SS」, or 「N 天 H:MM:SS」 from 24 hours on. Negative → 「0:00:00」.
    static func duration(_ seconds: Int64) -> String {
        let total = max(0, seconds)
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let minutes = (total % 3_600) / 60
        let secs = total % 60
        let clock = "\(hours):\(twoDigits(minutes)):\(twoDigits(secs))"
        return days > 0 ? "\(days) 天 \(clock)" : clock
    }

    /// 「42 ms」; nil or negative (unknown) → 「—」.
    static func milliseconds(_ ms: Int64?) -> String {
        guard let ms, ms >= 0 else { return "—" }
        return "\(ms) ms"
    }

    /// A share of 1 in tenths of a percent: 0.1234 → 「12.3%」, 0.5 → 「50%」, 0.9996 → 「100%」.
    /// Whole numbers print without a decimal. Negative, NaN or infinite → 「0%」.
    static func percent(_ fraction: Double) -> String {
        guard fraction.isFinite, fraction > 0 else { return "0%" }
        let tenths = Int64((min(fraction, 1_000_000) * 1000).rounded(.toNearestOrAwayFromZero))
        let whole = tenths / 10
        let decimal = tenths % 10
        return decimal == 0 ? "\(whole)%" : "\(whole).\(decimal)%"
    }

    /// The spoken form of a unit for VoiceOver: 「MB/s」 → 「兆字节每秒」.
    static func spokenUnit(_ unit: String) -> String {
        switch unit {
        case "B": "字节"
        case "KB": "千字节"
        case "MB": "兆字节"
        case "GB": "吉字节"
        case "TB": "太字节"
        case "B/s": "字节每秒"
        case "KB/s": "千字节每秒"
        case "MB/s": "兆字节每秒"
        case "GB/s": "吉字节每秒"
        default: unit
        }
    }

    // MARK: Scaling

    /// Divides by 1000 until the value reads below 1000 (or the last unit is reached), rounding
    /// first: 999.6 KB reads 「1000」 and so becomes 「1.00 MB」.
    private static func scaled(_ input: Double, units: [String]) -> (value: String, unit: String) {
        var value = input
        var index = 0
        while value >= 1000, index < units.count - 1 {
            value /= 1000
            index += 1
        }
        while true {
            let text: String
            let rounded: Double
            if index == 0 {
                // Whole bytes.
                rounded = value.rounded(.toNearestOrAwayFromZero)
                text = fixed(rounded, decimals: 0)
            } else {
                (text, rounded) = significant(value)
            }
            if rounded >= 1000, index < units.count - 1 {
                value /= 1000
                index += 1
                continue
            }
            return (text, units[index])
        }
    }

    /// Three significant digits: 2 decimals below 10, 1 below 100, none above. A value that
    /// rounds up across a boundary (9.996 → 10.00) is formatted again with fewer decimals.
    private static func significant(_ value: Double) -> (text: String, rounded: Double) {
        var decimals = value < 10 ? 2 : (value < 100 ? 1 : 0)
        while true {
            let rounded = round(value, decimals: decimals)
            if decimals == 2 && rounded >= 10 {
                decimals = 1
                continue
            }
            if decimals == 1 && rounded >= 100 {
                decimals = 0
                continue
            }
            return (fixed(rounded, decimals: decimals), rounded)
        }
    }

    private static func round(_ value: Double, decimals: Int) -> Double {
        let scale = power(decimals)
        return (value * scale).rounded(.toNearestOrAwayFromZero) / scale
    }

    /// Formats without a locale: integer part, a dot and exactly `decimals` digits.
    private static func fixed(_ value: Double, decimals: Int) -> String {
        let scale = power(decimals)
        let units = (value * scale).rounded(.toNearestOrAwayFromZero)
        // Clamped to a range Int64 holds exactly enough for display (Int64.max bytes is 9.2 EB).
        let scaled = Int64(min(max(units, 0), 9.0e18))
        guard decimals > 0 else { return String(scaled) }
        let divisor = Int64(scale)
        let whole = scaled / divisor
        var fraction = String(scaled % divisor)
        while fraction.count < decimals {
            fraction = "0" + fraction
        }
        return "\(whole).\(fraction)"
    }

    private static func power(_ decimals: Int) -> Double {
        switch decimals {
        case 0: 1
        case 1: 10
        default: 100
        }
    }

    private static func twoDigits(_ value: Int64) -> String {
        value < 10 ? "0\(value)" : "\(value)"
    }
}
