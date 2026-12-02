import Foundation

// Pure presentation helpers of 安全组件 and 模型, Foundation only so the Linux XCTests run.

/// The components by row group, in the core's order of first appearance.
enum ComponentGroups {
    struct Group: Equatable {
        let title: String
        let entries: [ModuleEntry]
    }

    static func make(_ entries: [ModuleEntry]) -> [Group] {
        var order: [String] = []
        var byTitle: [String: [ModuleEntry]] = [:]
        for entry in entries {
            let title = entry.group.isEmpty ? "其他" : entry.group
            if byTitle[title] == nil { order.append(title) }
            byTitle[title, default: []].append(entry)
        }
        return order.map { Group(title: $0, entries: byTitle[$0] ?? []) }
    }
}

enum ParamFormat {
    /// "3%", "15 s", "1.5", "120 ms": at most two decimals, trailing zeros dropped.
    static func value(_ value: Double, unit: String) -> String {
        let number = trimmed(value)
        switch unit {
        case "": return number
        case "%": return number + "%"
        default: return number + " " + unit
        }
    }

    /// 「可疑丢包率 3%，范围 1% 到 10%」.
    static func spoken(_ param: ModuleParam) -> String {
        "\(param.title) \(value(param.value, unit: param.unit))，范围 \(value(param.min, unit: param.unit)) 到 \(value(param.max, unit: param.unit))"
    }

    static func trimmed(_ value: Double) -> String {
        guard value.isFinite else { return "–" }
        let hundredths = Int((value * 100).rounded())
        let whole = hundredths / 100
        let fraction = abs(hundredths % 100)
        if fraction == 0 { return "\(whole)" }
        let sign = value < 0 && whole == 0 ? "-" : ""
        if fraction % 10 == 0 { return "\(sign)\(whole).\(fraction / 10)" }
        return "\(sign)\(whole).\(fraction < 10 ? "0" : "")\(fraction)"
    }
}
