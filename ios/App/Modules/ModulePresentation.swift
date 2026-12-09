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

extension CompareCardModel {
    /// The card of a decoded `ModulesEvaluate` comparison (SPEC11 §3.4): the same scores, cases and
    /// blocking reasons; a change the core did not name is derived from the two results.
    init(_ comparison: ModuleComparison) {
        func column(_ score: ModuleComparison.Score) -> Column {
            Column(version: Int(score.version), label: score.label, passed: score.passed, total: score.total,
                   avgScore: score.avgScore)
        }
        func result(_ outcome: ModuleComparison.Outcome) -> Result {
            Result(pass: outcome.pass, score: outcome.score, output: outcome.output)
        }
        func change(_ change: ModuleComparison.Change?) -> Change? {
            switch change {
            case .fixed: .fixed
            case .regressed: .regressed
            case .unchangedPass: .unchangedPass
            case .unchangedFail: .unchangedFail
            case .other, nil: nil
            }
        }
        self.init(
            id: comparison.id,
            title: comparison.title,
            live: column(comparison.live),
            candidate: comparison.candidate.map(column),
            cases: comparison.cases.map {
                Case(name: $0.name, input: $0.input, required: $0.required, live: result($0.live),
                     candidate: $0.candidate.map(result), change: change($0.change))
            },
            blocking: comparison.blocking,
            deltaPoints: comparison.deltaPoints
        )
    }
}

/// Times and symbols of 诊断与安全 › 模型.
enum ModuleText {
    /// 「今天 12:48」, or the date and time.
    static func time(_ date: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.calendar = calendar
        formatter.timeZone = calendar.timeZone
        if calendar.isDate(date, inSameDayAs: now) {
            formatter.dateFormat = "HH:mm"
            return "今天 " + formatter.string(from: date)
        }
        formatter.dateFormat = calendar.isDate(date, equalTo: now, toGranularity: .year) ? "M月d日 HH:mm" : "yyyy年M月d日 HH:mm"
        return formatter.string(from: date)
    }

    /// 「v1 → v2 · 今天 12:48」.
    static func meta(_ event: ModuleEvent, now: Date = Date(), calendar: Calendar = .current) -> String {
        guard let at = event.at else { return event.versionsText }
        return "\(event.versionsText) · \(time(at, now: now, calendar: calendar))"
    }

    /// The SF Symbol of a module's card tile, by kind.
    static func symbol(_ kind: ModuleEntry.Kind) -> String {
        switch kind {
        case .model: "brain"
        case .ruleset: "list.bullet.rectangle"
        case .params: "slider.horizontal.3"
        case .fixed, .other: "shield"
        }
    }
}

/// The words of Cuven Sulfur's card on 模型 (owner's brief: plain words, few buttons). Never calls
/// Sulfur or a part of it a neural network: none of its parts is one.
enum SulfurText {
    /// The card's title.
    static let title = "Cuven Sulfur"
    /// The one plain line under the title.
    static let line = "在本机识别可疑域名，发现限速。"
    /// The folded section that lists the jobs.
    static let contentsTitle = "包含什么"
    /// The folded version history.
    static let historyTitle = "版本记录"
    /// Under the jobs: what stays on the device.
    static let privacy = "都在本机运行，不上传任何域名或流量。"

    /// The jobs, joined for one line: 「识别可疑域名 · 发现限速」.
    static func jobs(_ heads: [ModuleHead]) -> String {
        heads.map(\.job).joined(separator: " · ")
    }

    /// The card's action: 「更新」 when a newer version is offered or waits, else 「检查更新」.
    static func action(hasUpdate: Bool) -> String {
        hasUpdate ? "更新" : "检查更新"
    }

    /// The line under the action once a check ran, never blank: what the last check found for Sulfur.
    /// `offered` is the newer Sulfur version the check found, if any.
    static func result(_ check: ModuleUpdater.CheckState, offered: Int64?, lastChecked: Date?,
                       now: Date = Date(), calendar: Calendar = .current) -> String {
        let when = lastChecked.map { " · " + ModuleText.time($0, now: now, calendar: calendar) } ?? ""
        switch check {
        case .never:
            if let offered { return "有新版本 v\(offered)" }
            return "轻点「检查更新」时才会联网"
        case .checking:
            return "正在检查"
        case .upToDate, .updates:
            if let offered { return "有新版本 v\(offered)" }
            return "已是最新" + when
        case .unavailable(let message):
            return message
        case .rejected:
            return "更新来源未通过校验，继续使用当前版本"
        }
    }
}
