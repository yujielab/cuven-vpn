import Foundation

// The JSON the core's module API returns (SPEC11 §3.3–§3.4, core/mobile/modules.go), decoded for
// 诊断与安全 › 模型 and 安全组件. Foundation only, so the Linux XCTests run. Unknown fields are
// ignored and unknown enum values decode to `.other`, so a newer core never breaks an older page.

/// One row of `ModulesList()`: a replaceable module (model, ruleset, params) or a fixed component.
struct ModuleEntry: Decodable, Equatable, Identifiable, Sendable {
    enum Kind: Equatable, Sendable {
        case model, ruleset, params, fixed
        case other(String)

        init(_ raw: String) {
            switch raw {
            case "model": self = .model
            case "ruleset": self = .ruleset
            case "params": self = .params
            case "fixed": self = .fixed
            default: self = .other(raw)
            }
        }
    }

    enum Status: Equatable, Sendable {
        /// The built-in version is in use.
        case builtin
        /// A downloaded version is in use.
        case active
        /// The activated version failed verification at load; the built-in one is in use.
        case fallback
        case other(String)

        init(_ raw: String) {
            switch raw {
            case "builtin": self = .builtin
            case "active": self = .active
            case "fallback": self = .fallback
            default: self = .other(raw)
            }
        }
    }

    let id: String
    let title: String
    let kind: Kind
    /// The row group of the component matrix: 传输加密, 防泄漏, 隐私 or 智能模块.
    let group: String
    let notes: String
    let builtinVersion: Int64
    let activeVersion: Int64
    let stagedVersions: [Int64]
    let status: Status
    /// Why the module fell back, or empty.
    let notice: String
    /// The throttle module's parameters in use, with their allowed ranges.
    let params: [ModuleParam]
    /// Cuven Sulfur's parts and what runs for each now; empty for every other row.
    let heads: [ModuleHead]
    /// The modules Cuven Sulfur's parts replace while it is enabled.
    let supersedes: [String]
    /// The enabled module whose part runs in this module's place ("sulfur"), or empty.
    let supersededBy: String

    /// Replaceable: it has versions the user can download, activate and roll back.
    var isReplaceable: Bool {
        switch kind {
        case .model, .ruleset, .params: true
        case .fixed, .other: false
        }
    }

    /// A downloaded version is in use (恢复内置版本 applies).
    var isOnDownloadedVersion: Bool { status == .active && activeVersion != builtinVersion }

    /// 「内置 v1」 or 「已启用 v2」.
    var versionChip: String {
        isOnDownloadedVersion ? "已启用 v\(activeVersion)" : "内置 v\(builtinVersion)"
    }

    /// The newest staged version above the one in use, if any.
    var newestStagedCandidate: Int64? {
        stagedVersions.filter { $0 > activeVersion }.max()
    }

    /// The id of Cuven Sulfur's row.
    static let sulfurID = "sulfur"

    private enum CodingKeys: String, CodingKey {
        case id, title, kind, group, notes, builtinVersion, activeVersion, stagedVersions, status, notice, params
        case heads, supersedes, supersededBy
    }

    init(id: String, title: String, kind: Kind, group: String = "", notes: String = "", builtinVersion: Int64 = 1,
         activeVersion: Int64 = 1, stagedVersions: [Int64] = [], status: Status = .builtin, notice: String = "",
         params: [ModuleParam] = [], heads: [ModuleHead] = [], supersedes: [String] = [], supersededBy: String = "") {
        self.id = id
        self.title = title
        self.kind = kind
        self.group = group
        self.notes = notes
        self.builtinVersion = builtinVersion
        self.activeVersion = activeVersion
        self.stagedVersions = stagedVersions
        self.status = status
        self.notice = notice
        self.params = params
        self.heads = heads
        self.supersedes = supersedes
        self.supersededBy = supersededBy
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? id
        kind = Kind(try c.decodeIfPresent(String.self, forKey: .kind) ?? "")
        group = try c.decodeIfPresent(String.self, forKey: .group) ?? ""
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        builtinVersion = try c.decodeIfPresent(Int64.self, forKey: .builtinVersion) ?? 0
        activeVersion = try c.decodeIfPresent(Int64.self, forKey: .activeVersion) ?? 0
        stagedVersions = try c.decodeIfPresent([Int64].self, forKey: .stagedVersions) ?? []
        status = Status(try c.decodeIfPresent(String.self, forKey: .status) ?? "builtin")
        notice = try c.decodeIfPresent(String.self, forKey: .notice) ?? ""
        params = try c.decodeIfPresent([ModuleParam].self, forKey: .params) ?? []
        heads = try c.decodeIfPresent([ModuleHead].self, forKey: .heads) ?? []
        supersedes = try c.decodeIfPresent([String].self, forKey: .supersedes) ?? []
        supersededBy = try c.decodeIfPresent(String.self, forKey: .supersededBy) ?? ""
    }
}

/// One part of Cuven Sulfur: its job in plain words (「识别可疑域名」), where it runs, and which
/// module and version runs for it now (Sulfur's own once enabled, else the earlier module's).
struct ModuleHead: Decodable, Equatable, Sendable, Identifiable {
    let id: String
    let job: String
    let site: String
    let module: String
    let version: Int64

    init(id: String, job: String, site: String = "", module: String = "", version: Int64 = 1) {
        self.id = id
        self.job = job
        self.site = site
        self.module = module
        self.version = version
    }

    private enum CodingKeys: String, CodingKey { case id, job, site, module, version }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        job = try c.decodeIfPresent(String.self, forKey: .job) ?? id
        site = try c.decodeIfPresent(String.self, forKey: .site) ?? ""
        module = try c.decodeIfPresent(String.self, forKey: .module) ?? ""
        version = try c.decodeIfPresent(Int64.self, forKey: .version) ?? 0
    }
}

/// A throttle parameter in use, inside its fixed range.
struct ModuleParam: Decodable, Equatable, Sendable, Identifiable {
    let key: String
    let title: String
    let value: Double
    let min: Double
    let max: Double
    let unit: String

    var id: String { key }

    /// Where the value sits in its range, 0…1 (for a read-only fill row).
    var fraction: Double {
        guard max > min, value.isFinite else { return 0 }
        return Swift.min(Swift.max((value - min) / (max - min), 0), 1)
    }

    init(key: String, title: String, value: Double, min: Double, max: Double, unit: String) {
        self.key = key
        self.title = title
        self.value = value
        self.min = min
        self.max = max
        self.unit = unit
    }

    private enum CodingKeys: String, CodingKey { case key, title, value, min, max, unit }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        key = try c.decode(String.self, forKey: .key)
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? key
        value = try c.decodeIfPresent(Double.self, forKey: .value) ?? 0
        min = try c.decodeIfPresent(Double.self, forKey: .min) ?? 0
        max = try c.decodeIfPresent(Double.self, forKey: .max) ?? 0
        unit = try c.decodeIfPresent(String.self, forKey: .unit) ?? ""
    }
}

/// `ModulesCheckIndex`: the verified index's versions of the modules this app knows.
struct ModuleIndexCheck: Decodable, Equatable, Sendable {
    struct Available: Decodable, Equatable, Sendable {
        let id: String
        let version: Int64
        let title: String
        let notes: String
        let size: Int64
        /// Above the version in use.
        let newer: Bool

        init(id: String, version: Int64, title: String = "", notes: String = "", size: Int64 = 0, newer: Bool) {
            self.id = id
            self.version = version
            self.title = title
            self.notes = notes
            self.size = size
            self.newer = newer
        }

        private enum CodingKeys: String, CodingKey { case id, version, title, notes, size, newer }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            version = try c.decode(Int64.self, forKey: .version)
            title = try c.decodeIfPresent(String.self, forKey: .title) ?? id
            notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
            size = try c.decodeIfPresent(Int64.self, forKey: .size) ?? 0
            newer = try c.decodeIfPresent(Bool.self, forKey: .newer) ?? false
        }
    }

    let seq: UInt64
    let available: [Available]

    init(seq: UInt64, available: [Available]) {
        self.seq = seq
        self.available = available
    }

    private enum CodingKeys: String, CodingKey { case seq, available }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        seq = try c.decodeIfPresent(UInt64.self, forKey: .seq) ?? 0
        available = try c.decodeIfPresent([Available].self, forKey: .available) ?? []
    }

    /// The newest newer version per module, in index order of first appearance.
    var updates: [Available] {
        var newest: [String: Available] = [:]
        var order: [String] = []
        for entry in available where entry.newer {
            if let current = newest[entry.id] {
                if entry.version > current.version { newest[entry.id] = entry }
            } else {
                newest[entry.id] = entry
                order.append(entry.id)
            }
        }
        return order.compactMap { newest[$0] }
    }
}

/// `ModulesEvaluate` (SPEC11 §3.4): the live version against a staged candidate, case by case.
struct ModuleComparison: Decodable, Equatable, Sendable {
    struct Score: Decodable, Equatable, Sendable {
        let version: Int64
        let label: String
        let passed: Int
        let total: Int
        let avgScore: Double

        /// The pass rate, 0…1.
        var passRate: Double { total > 0 ? Double(passed) / Double(total) : 0 }

        init(version: Int64, label: String, passed: Int, total: Int, avgScore: Double) {
            self.version = version
            self.label = label
            self.passed = passed
            self.total = total
            self.avgScore = avgScore
        }

        private enum CodingKeys: String, CodingKey { case version, label, passed, total, avgScore }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            version = try c.decode(Int64.self, forKey: .version)
            label = try c.decodeIfPresent(String.self, forKey: .label) ?? "v\(version)"
            passed = try c.decodeIfPresent(Int.self, forKey: .passed) ?? 0
            total = try c.decodeIfPresent(Int.self, forKey: .total) ?? 0
            avgScore = try c.decodeIfPresent(Double.self, forKey: .avgScore) ?? 0
        }
    }

    struct Outcome: Decodable, Equatable, Sendable {
        let pass: Bool
        let score: Double
        let output: String

        private enum CodingKeys: String, CodingKey { case pass, score, output }

        init(pass: Bool, score: Double, output: String = "") {
            self.pass = pass
            self.score = score
            self.output = output
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            pass = try c.decodeIfPresent(Bool.self, forKey: .pass) ?? false
            score = try c.decodeIfPresent(Double.self, forKey: .score) ?? 0
            output = try c.decodeIfPresent(String.self, forKey: .output) ?? ""
        }
    }

    enum Change: Equatable, Sendable {
        case fixed, regressed, unchangedPass, unchangedFail
        case other(String)

        init(_ raw: String) {
            switch raw {
            case "fixed": self = .fixed
            case "regressed": self = .regressed
            case "unchanged-pass": self = .unchangedPass
            case "unchanged-fail": self = .unchangedFail
            default: self = .other(raw)
            }
        }

        var isChange: Bool { self == .fixed || self == .regressed }
    }

    struct Case: Decodable, Equatable, Sendable {
        let name: String
        let input: String
        let required: Bool
        let live: Outcome
        let candidate: Outcome?
        let change: Change?

        init(name: String, input: String = "", required: Bool = false, live: Outcome, candidate: Outcome? = nil,
             change: Change? = nil) {
            self.name = name
            self.input = input
            self.required = required
            self.live = live
            self.candidate = candidate
            self.change = change
        }

        private enum CodingKeys: String, CodingKey { case name, input, required, live, candidate, change }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
            input = try c.decodeIfPresent(String.self, forKey: .input) ?? ""
            required = try c.decodeIfPresent(Bool.self, forKey: .required) ?? false
            live = try c.decode(Outcome.self, forKey: .live)
            candidate = try c.decodeIfPresent(Outcome.self, forKey: .candidate)
            change = try c.decodeIfPresent(String.self, forKey: .change).map(Change.init)
        }
    }

    /// The case filter of the compare card: 全部 / 有变化 / vN 未通过.
    enum Filter: Hashable, CaseIterable, Sendable {
        case all, changed, failingInCandidate
    }

    let id: String
    let title: String
    let live: Score
    let candidate: Score?
    let deltaPoints: Int
    let cases: [Case]
    /// Why the candidate cannot be activated (its failing required cases); empty when it can.
    let blocking: [String]

    init(id: String, title: String, live: Score, candidate: Score?, deltaPoints: Int, cases: [Case],
         blocking: [String]) {
        self.id = id
        self.title = title
        self.live = live
        self.candidate = candidate
        self.deltaPoints = deltaPoints
        self.cases = cases
        self.blocking = blocking
    }

    private enum CodingKeys: String, CodingKey { case id, title, live, candidate, deltaPoints, cases, blocking }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? id
        live = try c.decode(Score.self, forKey: .live)
        candidate = try c.decodeIfPresent(Score.self, forKey: .candidate)
        deltaPoints = try c.decodeIfPresent(Int.self, forKey: .deltaPoints) ?? 0
        cases = try c.decodeIfPresent([Case].self, forKey: .cases) ?? []
        blocking = try c.decodeIfPresent([String].self, forKey: .blocking) ?? []
    }

    /// The candidate may be activated: there is one, and no required case blocks it.
    var canActivate: Bool { candidate != nil && blocking.isEmpty }

    func cases(_ filter: Filter) -> [Case] {
        switch filter {
        case .all: cases
        case .changed: cases.filter { $0.change?.isChange == true }
        case .failingInCandidate: cases.filter { $0.candidate.map { !$0.pass } ?? false }
        }
    }

    func count(_ filter: Filter) -> Int { cases(filter).count }

    /// 「+25 分」, 「−3 分」 or 「±0 分」.
    var deltaText: String {
        if deltaPoints > 0 { return "+\(deltaPoints) 分" }
        if deltaPoints < 0 { return "−\(-deltaPoints) 分" }
        return "±0 分"
    }
}

/// One event of `ModulesHistory()`, newest first.
struct ModuleEvent: Decodable, Equatable, Sendable, Identifiable {
    enum Kind: Equatable, Sendable {
        case staged, activated, rolledBack, refused, fallback
        case other(String)

        init(_ raw: String) {
            switch raw {
            case "staged": self = .staged
            case "activated": self = .activated
            case "rolledBack": self = .rolledBack
            case "refused": self = .refused
            case "fallback": self = .fallback
            default: self = .other(raw)
            }
        }

        /// The event's tag on its card, or nil for a staged version still waiting for a decision.
        var tag: String? {
            switch self {
            case .activated: "已启用"
            case .rolledBack: "已回退"
            case .refused: "已拒绝"
            case .fallback: "已回落"
            case .staged: "待处理"
            case .other: nil
            }
        }
    }

    let moduleID: String
    let title: String
    let from: Int64
    let to: Int64
    let kind: Kind
    let at: Date?

    /// Events have no identifier of their own; position and content make one.
    var id: String { "\(moduleID)|\(from)|\(to)|\(kind)|\(at?.timeIntervalSince1970 ?? 0)" }

    init(moduleID: String, title: String, from: Int64, to: Int64, kind: Kind, at: Date?) {
        self.moduleID = moduleID
        self.title = title
        self.from = from
        self.to = to
        self.kind = kind
        self.at = at
    }

    private enum CodingKeys: String, CodingKey {
        case moduleID = "id", title, from, to, kind, at
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        moduleID = try c.decode(String.self, forKey: .moduleID)
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? moduleID
        from = try c.decodeIfPresent(Int64.self, forKey: .from) ?? 0
        to = try c.decodeIfPresent(Int64.self, forKey: .to) ?? 0
        kind = Kind(try c.decodeIfPresent(String.self, forKey: .kind) ?? "")
        at = (try c.decodeIfPresent(String.self, forKey: .at)).flatMap(ModuleJSON.date)
    }

    /// 「v1 → v2」.
    var versionsText: String { from == to ? "v\(to)" : "v\(from) → v\(to)" }

    /// The tag on the event's card: a staged version reads 「待处理」 only while it still waits for
    /// a decision, and 「已下载」 once it was activated, superseded or rolled away.
    func tagText(pending: Bool) -> String? {
        if kind == .staged { return pending ? "待处理" : "已下载" }
        return kind.tag
    }
}

/// The 更新记录 filter (SPEC11 §3.5): 待处理 (staged, undecided) / 已处理 / 全部.
enum ModuleHistoryFilter: Hashable, CaseIterable, Sendable {
    case pending, handled, all

    var title: String {
        switch self {
        case .pending: "待处理"
        case .handled: "已处理"
        case .all: "全部"
        }
    }

    /// A staged event is pending while its version is still staged for its module (neither
    /// activated nor discarded since); every other event is handled.
    static func isPending(_ event: ModuleEvent, modules: [ModuleEntry]) -> Bool {
        guard event.kind == .staged else { return false }
        guard let module = modules.first(where: { $0.id == event.moduleID }) else { return false }
        return module.stagedVersions.contains(event.to) && event.to > module.activeVersion
    }

    func apply(_ events: [ModuleEvent], modules: [ModuleEntry]) -> [ModuleEvent] {
        switch self {
        case .all: events
        case .pending: events.filter { Self.isPending($0, modules: modules) }
        case .handled: events.filter { !Self.isPending($0, modules: modules) }
        }
    }

    /// The activation whose ↶ 撤销 rolls back: the newest activation of a module that is still
    /// in use. Superseded activations get no undo (VISUAL11 SD5).
    static func undoableActivation(for event: ModuleEvent, in events: [ModuleEvent], modules: [ModuleEntry]) -> Bool {
        guard event.kind == .activated,
              let module = modules.first(where: { $0.id == event.moduleID }),
              module.isOnDownloadedVersion, module.activeVersion == event.to else { return false }
        // Newest first: the first activation of this module is the current one.
        let newest = events.first { $0.moduleID == event.moduleID && ($0.kind == .activated || $0.kind == .rolledBack) }
        return newest == event
    }
}

enum ModuleJSON {
    /// Decodes `T` from the core's JSON string; nil when it is not valid.
    static func decode<T: Decodable>(_ type: T.Type, from json: String) -> T? {
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(T.self, from: data)
    }

    /// RFC 3339 with or without fractional seconds.
    static func date(_ text: String) -> Date? {
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        if let date = plain.date(from: text) { return date }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: text)
    }
}
