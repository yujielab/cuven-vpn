import Foundation

/// The `Server-Timing` response header (W3C Server Timing) and the latency sample it corrects
/// (SPEC10 §2.1): the server's own processing time is not network round trip.
///
/// speed.cloudflare.com has reported that time as `cfRequestDuration;dur=<ms>`. Since then its
/// answers carry `cfSpeedEdge;dur=<ms>, cfSpeedWorker;dur=<ms>` instead (checked on 2026-12-02),
/// and Cloudflare's own client (@cloudflare/speedtest 1.17.0, `cfGetServerTime`) uses
/// `cfRequestDuration` when it is there and the sum of the `cfSpeed…` durations otherwise. So do
/// we, so the latency matches speed.cloudflare.com in a browser.
enum ServerTiming {
    struct Metric: Equatable, Sendable {
        var name: String
        /// The `dur` parameter in milliseconds; nil when missing, malformed or negative.
        var duration: Double?
    }

    /// Durations at or below this are ignored, as Cloudflare's client does.
    static let minimumDuration = 0.01

    /// The metrics of a header value such as
    /// `cfSpeedEdge;dur=5, cfL4;desc="?proto=TCP&rtt=1", cfSpeedWorker;dur=23`, in order.
    /// Commas and semicolons inside quoted strings do not split.
    static func metrics(in header: String?) -> [Metric] {
        guard let header else { return [] }
        return split(header, on: ",").compactMap { entry in
            let parts = split(entry, on: ";")
            guard let name = parts.first?.trimmingCharacters(in: .whitespaces), !name.isEmpty else { return nil }
            var duration: Double?
            for parameter in parts.dropFirst() {
                guard let equals = parameter.firstIndex(of: "=") else { continue }
                let key = parameter[..<equals].trimmingCharacters(in: .whitespaces)
                guard key.caseInsensitiveCompare("dur") == .orderedSame else { continue }
                let value = unquote(parameter[parameter.index(after: equals)...].trimmingCharacters(in: .whitespaces))
                if let ms = Double(value), ms.isFinite, ms >= 0 {
                    duration = ms
                }
                break
            }
            return Metric(name: name, duration: duration)
        }
    }

    /// The `dur` of the first metric named `metric` (names compare without case).
    static func duration(of metric: String, in header: String?) -> Double? {
        metrics(in: header).first { $0.name.caseInsensitiveCompare(metric) == .orderedSame }?.duration
    }

    /// The server's processing time in milliseconds: `cfRequestDuration` (also spelled
    /// `cfReqDur`) when it is above `minimumDuration`, otherwise the sum of the `cfSpeed…`
    /// durations when that is. nil when the header gives neither.
    static func serverProcessingMs(in header: String?) -> Double? {
        let metrics = metrics(in: header)
        if let request = metrics.first(where: { isRequestDuration($0.name) })?.duration, request > minimumDuration {
            return request
        }
        let speed = metrics.filter { $0.name.lowercased().hasPrefix("cfspeed") }.compactMap(\.duration).reduce(0, +)
        return speed > minimumDuration ? speed : nil
    }

    /// One round trip in milliseconds: from the request's start to the response's first byte,
    /// minus the server's processing time when the header gives it (never below 0). nil when a
    /// date is missing or the interval is negative.
    static func latencyMs(requestStart: Date?, responseStart: Date?, serverTiming: String?) -> Double? {
        guard let requestStart, let responseStart else { return nil }
        let raw = responseStart.timeIntervalSince(requestStart) * 1000
        guard raw.isFinite, raw >= 0 else { return nil }
        return max(0, raw - (serverProcessingMs(in: serverTiming) ?? 0))
    }

    /// cfRequestDuration, cfReqDuration, cfRequestDur or cfReqDur.
    private static func isRequestDuration(_ name: String) -> Bool {
        ["cfrequestduration", "cfreqduration", "cfrequestdur", "cfreqdur"].contains(name.lowercased())
    }

    /// Splits on `separator` outside quoted strings.
    private static func split(_ text: some StringProtocol, on separator: Character) -> [Substring] {
        let text = Substring(text)
        var parts: [Substring] = []
        var start = text.startIndex
        var quoted = false
        var escaped = false
        var index = text.startIndex
        while index < text.endIndex {
            let character = text[index]
            if escaped {
                escaped = false
            } else if quoted && character == "\\" {
                escaped = true
            } else if character == "\"" {
                quoted.toggle()
            } else if !quoted && character == separator {
                parts.append(text[start..<index])
                start = text.index(after: index)
            }
            index = text.index(after: index)
        }
        parts.append(text[start...])
        return parts
    }

    /// A quoted-string's content; a token as it is.
    private static func unquote(_ value: String) -> String {
        guard value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") else { return value }
        var result = ""
        var escaped = false
        for character in value.dropFirst().dropLast() {
            if escaped {
                result.append(character)
                escaped = false
            } else if character == "\\" {
                escaped = true
            } else {
                result.append(character)
            }
        }
        return result
    }
}
