import Foundation

// The pure logic behind the Panels components: slider mapping and snapping, matrix tri-state
// math and the permission matrix model, filter and pill selection, letter tiles, the
// word-and-character atoms of an event card's text and the CompareCard model. Foundation only, so the Linux XCTests run it
// (Tests/PanelLogicTests.swift).

// MARK: - Step slider (R6)

/// A slider with a few stops: the knob follows the finger over a continuous fraction and snaps to
/// the nearest stop on release.
enum StepSliderMath {
    /// How far the knob's centre travels: half a knob in from each end of the track.
    static func travel(width: CGFloat, knob: CGFloat) -> CGFloat {
        max(0, width - knob)
    }

    /// The fraction (0…1) of stop `index` among `count` evenly spaced stops.
    static func fraction(index: Int, count: Int) -> Double {
        guard count > 1 else { return 0 }
        return Double(min(max(index, 0), count - 1)) / Double(count - 1)
    }

    /// The fraction under a finger at `x` in the track's own coordinates.
    static func fraction(location x: CGFloat, width: CGFloat, knob: CGFloat) -> Double {
        let travel = travel(width: width, knob: knob)
        guard travel > 0 else { return 0 }
        return Double(min(max((x - knob / 2) / travel, 0), 1))
    }

    /// The knob centre for `fraction`.
    static func knobCenter(fraction: Double, width: CGFloat, knob: CGFloat) -> CGFloat {
        knob / 2 + CGFloat(min(max(fraction, 0), 1)) * travel(width: width, knob: knob)
    }

    /// The stop nearest to `fraction` (ties go to the higher stop).
    static func nearestIndex(fraction: Double, count: Int) -> Int {
        guard count > 1 else { return 0 }
        let position = min(max(fraction, 0), 1) * Double(count - 1)
        return min(Int((position + 0.5).rounded(.down)), count - 1)
    }

    /// The stops the knob passed over moving from `from` to `to` (the start excluded, the
    /// destination included), nearest first: one selection haptic each.
    static func crossedStops(from: Double, to: Double, count: Int) -> [Int] {
        guard count > 1, from != to else { return [] }
        let stops = (0..<count).filter { index in
            let stop = fraction(index: index, count: count)
            return from < to ? (stop > from && stop <= to) : (stop < from && stop >= to)
        }
        return from < to ? stops : stops.reversed()
    }

    /// The stop after an accessibility increment (+1) or decrement (−1), clamped.
    static func stepped(index: Int, by delta: Int, count: Int) -> Int {
        guard count > 0 else { return 0 }
        return min(max(index + delta, 0), count - 1)
    }
}

// MARK: - Fill slider (R7)

/// A row whose grey background fills up to the value.
enum FillSliderMath {
    /// The filled fraction of `value` in `range`, clamped.
    static func fraction(value: Double, range: ClosedRange<Double>) -> Double {
        let span = range.upperBound - range.lowerBound
        guard span > 0 else { return 0 }
        return min(max((value - range.lowerBound) / span, 0), 1)
    }

    /// The value at `fraction`, snapped to `step` counted from the lower bound and clamped.
    static func value(fraction: Double, range: ClosedRange<Double>, step: Double?) -> Double {
        let span = range.upperBound - range.lowerBound
        let raw = range.lowerBound + min(max(fraction, 0), 1) * span
        guard let step, step > 0 else { return raw }
        let snapped = range.lowerBound + ((raw - range.lowerBound) / step).rounded() * step
        return min(max(snapped, range.lowerBound), range.upperBound)
    }

    /// The fraction under a finger at `x` across a row `width` wide.
    static func fraction(location x: CGFloat, width: CGFloat) -> Double {
        guard width > 0 else { return 0 }
        return Double(min(max(x / width, 0), 1))
    }

    /// Interior tick marks, one per step, when there are at most `maxTicks` of them; none
    /// otherwise (a dense comb reads as texture, not as steps).
    static func tickFractions(range: ClosedRange<Double>, step: Double?, maxTicks: Int = 12) -> [Double] {
        let span = range.upperBound - range.lowerBound
        guard let step, step > 0, span > 0 else { return [] }
        let count = Int((span / step).rounded(.down))
        guard count > 1, count - 1 <= maxTicks else { return [] }
        return (1..<count).map { Double($0) * step / span }
    }
}

// MARK: - Permission matrix (R4)

/// One cell of a permission matrix.
enum MatrixCellState: Equatable, Hashable, Sendable {
    /// On and changeable (a blue check).
    case on
    /// Off and changeable (an empty box).
    case off
    /// On and enforced: it cannot be turned off here (a grey locked check).
    case locked
    /// The row does not apply to this column: nothing is drawn (VISUAL11 M11).
    case unavailable

    var isOn: Bool { self == .on || self == .locked }
    var applies: Bool { self != .unavailable }
    var isEditable: Bool { self == .on || self == .off }
}

/// The state of a column or group checkbox.
enum TriState: Equatable, Sendable {
    case on, off, mixed
}

enum MatrixMath {
    /// 「n / m」: cells that are on (locked or not) among the cells that apply.
    static func count(_ cells: [MatrixCellState]) -> (on: Int, total: Int) {
        let applicable = cells.filter(\.applies)
        return (applicable.filter(\.isOn).count, applicable.count)
    }

    /// All applicable cells on → on; none → off; otherwise mixed. No applicable cell → off.
    static func triState(_ cells: [MatrixCellState]) -> TriState {
        let (on, total) = count(cells)
        if total == 0 || on == 0 { return .off }
        return on == total ? .on : .mixed
    }

    /// Every applicable cell is enforced, so the column checkbox is drawn locked.
    static func isLocked(_ cells: [MatrixCellState]) -> Bool {
        let applicable = cells.filter(\.applies)
        return !applicable.isEmpty && applicable.allSatisfy { $0 == .locked }
    }

    /// A tap on an editable cell: on ↔ off. Locked and unavailable cells never change.
    static func toggled(_ state: MatrixCellState) -> MatrixCellState {
        switch state {
        case .on: .off
        case .off: .on
        case .locked, .unavailable: state
        }
    }

    /// A tap on a column (or group) checkbox: a fully-on column turns its editable cells off;
    /// otherwise every editable cell turns on. Locked and unavailable cells never change.
    static func columnToggled(_ cells: [MatrixCellState]) -> [MatrixCellState] {
        let target: MatrixCellState = triState(cells) == .on ? .off : .on
        return cells.map { $0.isEditable ? target : $0 }
    }

    /// The cells whose state differs from `baseline` (the changed dots). A key missing from the
    /// baseline counts as changed.
    static func changed<Key: Hashable>(_ cells: [Key: MatrixCellState],
                                       baseline: [Key: MatrixCellState]) -> Set<Key> {
        Set(cells.compactMap { key, state in baseline[key] == state ? nil : key })
    }
}

/// The rows, groups and columns of a permission matrix.
struct PermissionMatrixModel {
    struct Column: Identifiable {
        let id: String
        /// The short header (「标准」「智能」「高安全」).
        let title: String
        /// What VoiceOver reads (「智能模式」).
        let spokenTitle: String

        init(_ id: String, title: String, spokenTitle: String? = nil) {
            self.id = id
            self.title = title
            self.spokenTitle = spokenTitle ?? title
        }
    }

    struct Row: Identifiable {
        let id: String
        let title: String
        var subtitle: String?
        /// Cells by column id; a missing cell does not apply.
        var cells: [String: MatrixCellState]

        func cell(_ column: String) -> MatrixCellState { cells[column] ?? .unavailable }
    }

    struct Group: Identifiable {
        let id: String
        let title: String
        var rows: [Row]
    }

    var columns: [Column]
    var groups: [Group]

    var rows: [Row] { groups.flatMap(\.rows) }

    func cells(column: String) -> [MatrixCellState] {
        rows.map { $0.cell(column) }
    }

    func cells(group: Group, column: String) -> [MatrixCellState] {
        group.rows.map { $0.cell(column) }
    }

    /// The changed-dot key of a cell.
    static func key(row: String, column: String) -> String { row + "|" + column }
}

// MARK: - Filter pills and segmented pills (R1, R3, R5)

enum FilterSelection {
    /// A multi-select chip tap: adds `value`, or removes it when it was selected.
    static func toggling<Value: Hashable>(_ value: Value, in selection: Set<Value>) -> Set<Value> {
        var next = selection
        if next.remove(value) == nil { next.insert(value) }
        return next
    }

    /// Whether an item with `value` is shown: an empty selection shows everything.
    static func includes<Value: Hashable>(_ value: Value, selection: Set<Value>) -> Bool {
        selection.isEmpty || selection.contains(value)
    }

    /// The items a multi-select filter shows, in their order.
    static func apply<Item, Value: Hashable>(_ items: [Item], selection: Set<Value>,
                                             key: (Item) -> Value) -> [Item] {
        items.filter { includes(key($0), selection: selection) }
    }

    /// The summary row's count: 「5 / 10 条」.
    static func summary(shown: Int, total: Int, unit: String) -> String {
        "\(shown) / \(total) \(unit)"
    }

    /// A pill as VoiceOver reads it: 「建议添加，3 项」.
    static func spokenLabel(title: String, count: Int?) -> String {
        guard let count else { return title }
        return "\(title)，\(count) 项"
    }
}

enum PillSelection {
    /// The value the pill sits on: `selection` while it is offered, otherwise the first value.
    static func resolved<Value: Equatable>(_ selection: Value, in values: [Value]) -> Value? {
        values.contains(selection) ? selection : values.first
    }

    /// The value `offset` places after (or before) `selection`, clamped to the ends.
    static func neighbor<Value: Equatable>(of selection: Value, in values: [Value], offset: Int) -> Value? {
        guard let index = values.firstIndex(of: selection) else { return values.first }
        return values[min(max(index + offset, 0), values.count - 1)]
    }
}

/// The widths of a segmented control's segments in the offered width.
enum SegmentWidths {
    /// Equal shares when the widest segment fits one; otherwise each segment's own width plus an
    /// equal part of what is left; scaled down proportionally when even those do not fit.
    static func apportion(ideals: [CGFloat], total: CGFloat) -> [CGFloat] {
        guard !ideals.isEmpty else { return [] }
        let count = CGFloat(ideals.count)
        let share = total / count
        if (ideals.max() ?? 0) <= share { return ideals.map { _ in share } }
        let sum = ideals.reduce(0, +)
        if sum <= total { return ideals.map { $0 + (total - sum) / count } }
        return sum > 0 ? ideals.map { $0 * total / sum } : ideals.map { _ in share }
    }
}

// MARK: - Letter tiles (R5)

/// The letter tile of a domain row: never a favicon, which would mean a network fetch.
enum LetterTile {
    /// The first letter or digit of the name's first meaningful label, uppercased: 「*.」 and
    /// 「www.」 are skipped, an internationalized (xn--) label shows 「#」.
    static func letter(for name: String) -> String {
        var rest = Substring(name.trimmingCharacters(in: .whitespaces).lowercased())
        for prefix in ["*.", "www."] where rest.hasPrefix(prefix) {
            rest = rest.dropFirst(prefix.count)
        }
        if rest.hasPrefix("xn--") { return "#" }
        guard let first = rest.first(where: { $0.isLetter || $0.isNumber }) else { return "#" }
        return String(first).uppercased()
    }
}

// MARK: - Event card text (R3)

/// Splits text into the units a flow layout may not break: a Latin word with the spaces after
/// it, or one CJK character. Closing punctuation stays with the unit before it and opening
/// punctuation with the unit after it, so no line starts with 「，」 or ends with 「（」.
enum PanelTextAtoms {
    static func atoms(_ text: String) -> [String] {
        var atoms: [String] = []
        var current = ""
        var pendingOpen = ""

        func flush() {
            if !current.isEmpty { atoms.append(current) }
            current = ""
        }

        for character in text {
            if closing.contains(character) {
                if current.isEmpty, let last = atoms.popLast() { current = last }
                current.append(character)
                continue
            }
            if opening.contains(character) {
                flush()
                pendingOpen.append(character)
                continue
            }
            if character.isWhitespace {
                // Spaces end the unit before them and stay with it.
                if current.isEmpty, let last = atoms.popLast() { current = last }
                current.append(character)
                flush()
                continue
            }
            if isWide(character) {
                flush()
                current = pendingOpen + String(character)
                pendingOpen = ""
                flush()
                continue
            }
            // A Latin word continues; a word after a wide character starts a new unit.
            if let last = current.last, last.isWhitespace || isWide(last) { flush() }
            current += pendingOpen + String(character)
            pendingOpen = ""
        }
        current += pendingOpen
        flush()
        return atoms
    }

    private static let closing: Set<Character> = ["，", "。", "、", "；", "：", "！", "？", "）", "」", "』", "》", "”", ",", ".", ";", ":", "!", "?", ")"]
    private static let opening: Set<Character> = ["（", "「", "『", "《", "“", "("]

    /// CJK ideographs, kana, Hangul and full-width forms: each may break on its own.
    static func isWide(_ character: Character) -> Bool {
        guard let scalar = character.unicodeScalars.first?.value else { return false }
        switch scalar {
        case 0x1100...0x115F, 0x2E80...0x303E, 0x3041...0x33FF, 0x3400...0x4DBF, 0x4E00...0x9FFF,
             0xA000...0xA4CF, 0xAC00...0xD7A3, 0xF900...0xFAFF, 0xFE30...0xFE4F, 0xFF00...0xFF60,
             0xFFE0...0xFFE6, 0x20000...0x2FFFD, 0x30000...0x3FFFD:
            return true
        default:
            return false
        }
    }
}

// MARK: - CompareCard (R1, R2; SPEC11 §3.4)

/// A comparison of a live version and a candidate over the same evaluation cases. Decodes the
/// SPEC11 §3.4 JSON (`ModulesEvaluate`) as is; without a candidate it holds the live column only
/// and the card shows one score card.
struct CompareCardModel: Decodable, Equatable, Sendable {
    struct Column: Decodable, Equatable, Sendable {
        let version: Int
        /// 「v1 · 使用中」, 「v2 · 候选」.
        let label: String
        let passed: Int
        let total: Int
        let avgScore: Double

        /// The pass rate in whole percent.
        var percent: Int {
            total > 0 ? Int((Double(passed) / Double(total) * 100).rounded()) : 0
        }

        var fraction: Double {
            total > 0 ? min(max(Double(passed) / Double(total), 0), 1) : 0
        }

        /// 「4/8 通过 · 平均 0.63」.
        var summary: String {
            "\(passed)/\(total) 通过 · 平均 \(CompareCardModel.score(avgScore))"
        }

        /// VoiceOver: 「v1 使用中，8 个中通过 4 个，平均 0.63」.
        var spoken: String {
            "\(label.replacingOccurrences(of: " · ", with: " "))，\(total) 个中通过 \(passed) 个，平均 \(CompareCardModel.score(avgScore))"
        }
    }

    struct Result: Decodable, Equatable, Sendable {
        let pass: Bool
        let score: Double
        let output: String
    }

    enum Change: String, Decodable, Sendable {
        case fixed
        case regressed
        case unchangedPass = "unchanged-pass"
        case unchangedFail = "unchanged-fail"

        var changed: Bool { self == .fixed || self == .regressed }
    }

    struct Case: Decodable, Equatable, Sendable {
        let name: String
        let input: String
        let required: Bool
        let live: Result
        let candidate: Result?
        let change: Change

        private enum CodingKeys: String, CodingKey {
            case name, input, required, live, candidate, change
        }

        init(name: String, input: String, required: Bool, live: Result, candidate: Result?, change: Change?) {
            self.name = name
            self.input = input
            self.required = required
            self.live = live
            self.candidate = candidate
            self.change = change ?? Self.derive(live: live, candidate: candidate)
        }

        init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            let live = try container.decode(Result.self, forKey: .live)
            let candidate = try container.decodeIfPresent(Result.self, forKey: .candidate)
            let raw = try container.decodeIfPresent(String.self, forKey: .change)
            self.init(
                name: try container.decode(String.self, forKey: .name),
                input: try container.decodeIfPresent(String.self, forKey: .input) ?? "",
                required: try container.decodeIfPresent(Bool.self, forKey: .required) ?? false,
                live: live,
                candidate: candidate,
                change: raw.flatMap(Change.init(rawValue:))
            )
        }

        static func derive(live: Result, candidate: Result?) -> Change {
            guard let candidate else { return live.pass ? .unchangedPass : .unchangedFail }
            switch (live.pass, candidate.pass) {
            case (false, true): return .fixed
            case (true, false): return .regressed
            case (true, true): return .unchangedPass
            case (false, false): return .unchangedFail
            }
        }

        /// The result the card judges: the candidate's, or the live one without a candidate.
        var judged: Result { candidate ?? live }
    }

    /// The filter above the rows: 全部 / 有变化 / 候选未通过.
    enum Filter: Hashable, CaseIterable, Sendable {
        case all, changed, failing
    }

    let id: String
    let title: String
    let live: Column
    let candidate: Column?
    let cases: [Case]
    /// Why the candidate cannot be enabled (required cases that fail).
    let blocking: [String]
    private let reportedDelta: Int?

    private enum CodingKeys: String, CodingKey {
        case id, title, live, candidate, deltaPoints, cases, blocking
    }

    init(id: String, title: String, live: Column, candidate: Column?, cases: [Case], blocking: [String] = [],
         deltaPoints: Int? = nil) {
        self.id = id
        self.title = title
        self.live = live
        self.candidate = candidate
        self.cases = cases
        self.blocking = blocking
        reportedDelta = deltaPoints
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        title = try container.decodeIfPresent(String.self, forKey: .title) ?? ""
        live = try container.decode(Column.self, forKey: .live)
        candidate = try container.decodeIfPresent(Column.self, forKey: .candidate)
        cases = try container.decodeIfPresent([Case].self, forKey: .cases) ?? []
        blocking = try container.decodeIfPresent([String].self, forKey: .blocking) ?? []
        reportedDelta = try container.decodeIfPresent(Int.self, forKey: .deltaPoints)
    }

    /// Decodes the §3.4 JSON; nil when it is not one.
    static func decode(_ json: String) -> CompareCardModel? {
        try? JSONDecoder().decode(CompareCardModel.self, from: Data(json.utf8))
    }

    /// The candidate's pass rate minus the live one's, in points; nil without a candidate.
    var deltaPoints: Int? {
        guard let candidate else { return nil }
        return reportedDelta ?? (candidate.percent - live.percent)
    }

    /// 「+25 分」, 「−5 分」, 「0 分」.
    var deltaText: String? {
        guard let delta = deltaPoints else { return nil }
        if delta > 0 { return "+\(delta) 分" }
        if delta < 0 { return "−\(-delta) 分" }
        return "0 分"
    }

    /// VoiceOver: 「提升 25 分」, 「下降 5 分」, 「持平」.
    var spokenDelta: String? {
        guard let delta = deltaPoints else { return nil }
        if delta > 0 { return "提升 \(delta) 分" }
        if delta < 0 { return "下降 \(-delta) 分" }
        return "持平"
    }

    /// 「v1 与 v2 · 同样 8 个用例」, or 「v1 · 8 个用例」 without a candidate.
    var subtitle: String {
        guard let candidate else { return "v\(live.version) · \(cases.count) 个用例" }
        return "v\(live.version) 与 v\(candidate.version) · 同样 \(cases.count) 个用例"
    }

    /// The filter's title: 「全部」, 「有变化」, 「v2 未通过」.
    func title(_ filter: Filter) -> String {
        switch filter {
        case .all: "全部"
        case .changed: "有变化"
        case .failing: "v\((candidate ?? live).version) 未通过"
        }
    }

    /// Whether `item` shows under `filter`.
    func matches(_ item: Case, _ filter: Filter) -> Bool {
        switch filter {
        case .all: true
        case .changed: item.change.changed
        case .failing: !item.judged.pass
        }
    }

    func cases(_ filter: Filter) -> [Case] {
        cases.filter { matches($0, filter) }
    }

    func count(_ filter: Filter) -> Int { cases(filter).count }

    /// Two decimals, as the reference prints scores.
    static func score(_ value: Double) -> String {
        String(format: "%.2f", value)
    }
}
