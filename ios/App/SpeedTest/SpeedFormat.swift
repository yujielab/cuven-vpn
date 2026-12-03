import Foundation

/// Number formatting for 测速 (SPEC10 §2). Pure and locale-independent: ASCII digits, a dot as the
/// decimal separator, round half away from zero. Unknown values are 「–」, never 0.
enum SpeedFormat {
    /// What an unknown value shows.
    static let placeholder = "–"

    /// Mbps to three significant digits: 「5.38」, 「19.6」, 「123」, and whole numbers from 100
    /// on (「1234」). nil, negative or not finite → 「–」.
    static func mbps(_ value: Double?) -> String {
        guard let value, value.isFinite, value >= 0 else { return placeholder }
        switch value {
        case 99.95...: return fixed(value, decimals: 0)
        case 9.995...: return fixed(value, decimals: 1)
        case 0.9995...: return fixed(value, decimals: 2)
        case 0: return "0"
        default: return fixed(value, decimals: 3)
        }
    }

    /// Milliseconds: whole from 100 on (「117」), otherwise one decimal without a trailing zero
    /// (「24.6」, 「5.5」, 「23」). nil, negative or not finite → 「–」.
    static func milliseconds(_ value: Double?) -> String {
        guard let value, value.isFinite, value >= 0 else { return placeholder }
        if value >= 99.95 { return fixed(value, decimals: 0) }
        let text = fixed(value, decimals: 1)
        return text.hasSuffix(".0") ? String(text.dropLast(2)) : text
    }

    /// A count with thousands separators: 「1,000」.
    static func count(_ value: Int) -> String {
        let digits = String(value.magnitude)
        var result = ""
        for (index, digit) in digits.enumerated() {
            if index > 0 && (digits.count - index) % 3 == 0 {
                result.append(",")
            }
            result.append(digit)
        }
        return value < 0 ? "-" + result : result
    }

    /// A share of 1 as a whole percent (「97%」). A share that is not exactly 0 or 1 never shows as
    /// 「0%」 or 「100%」: it gets one decimal instead (「99.9%」, 「0.1%」). nil → 「–」.
    static func percent(_ fraction: Double?) -> String {
        guard let fraction, fraction.isFinite else { return placeholder }
        let share = min(max(fraction, 0), 1)
        if share == 0 { return "0%" }
        if share == 1 { return "100%" }
        let whole = (share * 100).rounded(.toNearestOrAwayFromZero)
        if whole >= 100 {
            return fixed(tenths(min(share * 100, 99.9), .down), decimals: 1) + "%"
        }
        if whole <= 0 {
            return fixed(tenths(max(share * 100, 0.1), .up), decimals: 1) + "%"
        }
        return fixed(whole, decimals: 0) + "%"
    }

    /// 「182 MB」, for 本次测速用量.
    static func bytes(_ value: Int64) -> String {
        TrafficFormat.bytesText(value)
    }

    /// `value` rounded to tenths in `rule`'s direction.
    private static func tenths(_ value: Double, _ rule: FloatingPointRoundingRule) -> Double {
        (value * 10).rounded(rule) / 10
    }

    /// `value` with exactly `decimals` digits after the dot.
    private static func fixed(_ value: Double, decimals: Int) -> String {
        var scale = 1.0
        for _ in 0..<decimals { scale *= 10 }
        let scaled = (value * scale).rounded(.toNearestOrAwayFromZero)
        guard scaled < 9e15 else { return String(format: "%.0f", value) }
        let units = Int64(scaled)
        guard decimals > 0 else { return String(units) }
        let divisor = Int64(scale)
        let fraction = String(units % divisor)
        let padding = String(repeating: "0", count: decimals - fraction.count)
        return "\(units / divisor).\(padding)\(fraction)"
    }
}
