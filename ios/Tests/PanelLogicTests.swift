import XCTest
@testable import Cuven

/// The pure logic behind the Panels components (SPEC11 §2.1, §4): slider mapping and snapping,
/// matrix tri-state math, filter and pill selection, letter tiles, event text atoms and the
/// CompareCard model decoding the §3.4 JSON.
final class PanelLogicTests: XCTestCase {
    // MARK: Step slider

    func testStepSliderStopFractions() {
        XCTAssertEqual(StepSliderMath.fraction(index: 0, count: 3), 0)
        XCTAssertEqual(StepSliderMath.fraction(index: 1, count: 3), 0.5)
        XCTAssertEqual(StepSliderMath.fraction(index: 2, count: 3), 1)
        XCTAssertEqual(StepSliderMath.fraction(index: 7, count: 3), 1, "clamped")
        XCTAssertEqual(StepSliderMath.fraction(index: 0, count: 1), 0)
    }

    func testStepSliderFingerMapsInsideTheKnobTravel() {
        // A 228 pt track with a 28 pt knob travels 200 pt, from x 14 to x 214.
        XCTAssertEqual(StepSliderMath.travel(width: 228, knob: 28), 200)
        XCTAssertEqual(StepSliderMath.fraction(location: 14, width: 228, knob: 28), 0)
        XCTAssertEqual(StepSliderMath.fraction(location: 114, width: 228, knob: 28), 0.5)
        XCTAssertEqual(StepSliderMath.fraction(location: 214, width: 228, knob: 28), 1)
        XCTAssertEqual(StepSliderMath.fraction(location: -40, width: 228, knob: 28), 0, "clamped left")
        XCTAssertEqual(StepSliderMath.fraction(location: 900, width: 228, knob: 28), 1, "clamped right")
        XCTAssertEqual(StepSliderMath.knobCenter(fraction: 0.5, width: 228, knob: 28), 114)
        XCTAssertEqual(StepSliderMath.fraction(location: 10, width: 20, knob: 28), 0, "no travel")
    }

    func testStepSliderSnapsToTheNearestStop() {
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 0.0, count: 3), 0)
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 0.24, count: 3), 0)
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 0.25, count: 3), 1, "a tie goes up")
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 0.74, count: 3), 1)
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 0.76, count: 3), 2)
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 1.4, count: 3), 2)
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 0.6, count: 5), 2)
        XCTAssertEqual(StepSliderMath.nearestIndex(fraction: 0.6, count: 1), 0)
    }

    func testStepSliderCountsTheStopsTheKnobPasses() {
        // Three stops at 0, 0.5 and 1: one haptic per stop passed, nearest first.
        XCTAssertEqual(StepSliderMath.crossedStops(from: 0, to: 0.4, count: 3), [])
        XCTAssertEqual(StepSliderMath.crossedStops(from: 0, to: 0.5, count: 3), [1])
        XCTAssertEqual(StepSliderMath.crossedStops(from: 0.1, to: 1, count: 3), [1, 2])
        XCTAssertEqual(StepSliderMath.crossedStops(from: 1, to: 0, count: 3), [1, 0])
        XCTAssertEqual(StepSliderMath.crossedStops(from: 0.5, to: 0.5, count: 3), [])
        XCTAssertEqual(StepSliderMath.crossedStops(from: 0.5, to: 0.6, count: 3), [], "leaving a stop is not a crossing")
    }

    func testStepSliderAdjustableSteps() {
        XCTAssertEqual(StepSliderMath.stepped(index: 1, by: 1, count: 3), 2)
        XCTAssertEqual(StepSliderMath.stepped(index: 2, by: 1, count: 3), 2)
        XCTAssertEqual(StepSliderMath.stepped(index: 0, by: -1, count: 3), 0)
    }

    // MARK: Fill slider

    func testFillSliderMapsValuesAndSnapsToSteps() {
        let range = 50.0...500.0
        XCTAssertEqual(FillSliderMath.fraction(value: 50, range: range), 0)
        XCTAssertEqual(FillSliderMath.fraction(value: 275, range: range), 0.5)
        XCTAssertEqual(FillSliderMath.fraction(value: 900, range: range), 1, "clamped")
        XCTAssertEqual(FillSliderMath.value(fraction: 0.5, range: range, step: nil), 275)
        XCTAssertEqual(FillSliderMath.value(fraction: 0.51, range: range, step: 50), 300)
        XCTAssertEqual(FillSliderMath.value(fraction: 0.49, range: range, step: 50), 250)
        XCTAssertEqual(FillSliderMath.value(fraction: 2, range: range, step: 50), 500)
        XCTAssertEqual(FillSliderMath.value(fraction: -1, range: range, step: 50), 50)
        XCTAssertEqual(FillSliderMath.fraction(location: 50, width: 200), 0.25)
        XCTAssertEqual(FillSliderMath.fraction(location: 50, width: 0), 0)
        XCTAssertEqual(FillSliderMath.fraction(value: 3, range: 3...3), 0, "an empty range")
    }

    func testFillSliderTicksOnlyForAFewSteps() {
        XCTAssertEqual(FillSliderMath.tickFractions(range: 0...5, step: 1), [0.2, 0.4, 0.6, 0.8])
        XCTAssertEqual(FillSliderMath.tickFractions(range: 0...100, step: 1), [], "too dense")
        XCTAssertEqual(FillSliderMath.tickFractions(range: 0...5, step: nil), [])
    }

    // MARK: Matrix

    func testMatrixCountsAndTriState() {
        let cells: [MatrixCellState] = [.on, .locked, .off, .unavailable]
        XCTAssertEqual(MatrixMath.count(cells).on, 2)
        XCTAssertEqual(MatrixMath.count(cells).total, 3, "n/a cells are not counted")
        XCTAssertEqual(MatrixMath.triState(cells), .mixed)
        XCTAssertEqual(MatrixMath.triState([.on, .locked, .unavailable]), .on)
        XCTAssertEqual(MatrixMath.triState([.off, .unavailable]), .off)
        XCTAssertEqual(MatrixMath.triState([.unavailable]), .off)
        XCTAssertEqual(MatrixMath.triState([]), .off)
    }

    func testMatrixLockedColumns() {
        XCTAssertTrue(MatrixMath.isLocked([.locked, .locked, .unavailable]))
        XCTAssertFalse(MatrixMath.isLocked([.locked, .on]))
        XCTAssertFalse(MatrixMath.isLocked([.unavailable]))
    }

    func testMatrixTogglesNeverTouchEnforcedCells() {
        XCTAssertEqual(MatrixMath.toggled(.on), .off)
        XCTAssertEqual(MatrixMath.toggled(.off), .on)
        XCTAssertEqual(MatrixMath.toggled(.locked), .locked)
        XCTAssertEqual(MatrixMath.toggled(.unavailable), .unavailable)
        // A mixed column turns every editable cell on; a full one turns them off.
        XCTAssertEqual(MatrixMath.columnToggled([.on, .off, .locked, .unavailable]), [.on, .on, .locked, .unavailable])
        XCTAssertEqual(MatrixMath.columnToggled([.on, .locked]), [.off, .locked])
        XCTAssertEqual(MatrixMath.columnToggled([.off, .off]), [.on, .on])
    }

    func testMatrixChangedCells() {
        let baseline: [String: MatrixCellState] = ["a": .on, "b": .off, "c": .locked]
        let current: [String: MatrixCellState] = ["a": .on, "b": .on, "c": .locked, "d": .off]
        XCTAssertEqual(MatrixMath.changed(current, baseline: baseline), ["b", "d"])
        XCTAssertEqual(MatrixMath.changed(baseline, baseline: baseline), [])
    }

    // MARK: Filters and pills

    func testMultiSelectFilters() {
        XCTAssertEqual(FilterSelection.toggling("a", in: []), ["a"])
        XCTAssertEqual(FilterSelection.toggling("a", in: ["a", "b"]), ["b"])
        XCTAssertTrue(FilterSelection.includes("x", selection: Set<String>()), "nothing selected shows everything")
        XCTAssertFalse(FilterSelection.includes("x", selection: ["a"]))
        let items = [("bank.example", "exact"), ("pay.example", "sub"), ("tv.example", "sub")]
        XCTAssertEqual(FilterSelection.apply(items, selection: ["sub"], key: \.1).map(\.0), ["pay.example", "tv.example"])
        XCTAssertEqual(FilterSelection.apply(items, selection: Set<String>(), key: \.1).count, 3)
        XCTAssertEqual(FilterSelection.summary(shown: 5, total: 10, unit: "条"), "5 / 10 条")
        XCTAssertEqual(FilterSelection.spokenLabel(title: "建议添加", count: 3), "建议添加，3 项")
        XCTAssertEqual(FilterSelection.spokenLabel(title: "全部", count: nil), "全部")
    }

    func testPillSelectionResolvesAndSteps() {
        XCTAssertEqual(PillSelection.resolved("b", in: ["a", "b", "c"]), "b")
        XCTAssertEqual(PillSelection.resolved("z", in: ["a", "b"]), "a", "a value no longer offered falls back to the first")
        XCTAssertNil(PillSelection.resolved("z", in: [String]()))
        XCTAssertEqual(PillSelection.neighbor(of: "b", in: ["a", "b", "c"], offset: 1), "c")
        XCTAssertEqual(PillSelection.neighbor(of: "c", in: ["a", "b", "c"], offset: 1), "c")
        XCTAssertEqual(PillSelection.neighbor(of: "a", in: ["a", "b", "c"], offset: -1), "a")
    }

    func testSegmentWidths() {
        XCTAssertEqual(SegmentWidths.apportion(ideals: [60, 80, 90], total: 300), [100, 100, 100], "equal when all fit")
        XCTAssertEqual(SegmentWidths.apportion(ideals: [58, 92, 110], total: 290), [68, 102, 120],
                       "by content, sharing the rest, when the widest does not fit a third")
        XCTAssertEqual(SegmentWidths.apportion(ideals: [100, 100], total: 100), [50, 50], "scaled down")
        XCTAssertEqual(SegmentWidths.apportion(ideals: [], total: 100), [])
    }

    // MARK: Letter tiles and text atoms

    func testLetterTiles() {
        XCTAssertEqual(LetterTile.letter(for: "bank.example.com"), "B")
        XCTAssertEqual(LetterTile.letter(for: "*.pay.example"), "P")
        XCTAssertEqual(LetterTile.letter(for: "www.icbc.com.cn"), "I")
        XCTAssertEqual(LetterTile.letter(for: "1password.com"), "1")
        XCTAssertEqual(LetterTile.letter(for: "xn--fiqs8s.example"), "#")
        XCTAssertEqual(LetterTile.letter(for: "..."), "#")
    }

    func testTextAtomsKeepWordsAndPunctuationTogether() {
        XCTAssertEqual(PanelTextAtoms.atoms("Done! I charged"), ["Done! ", "I ", "charged"])
        XCTAssertEqual(PanelTextAtoms.atoms("已启用 v2，下次连接生效。"), ["已", "启", "用 ", "v2，", "下", "次", "连", "接", "生", "效。"])
        XCTAssertEqual(PanelTextAtoms.atoms("（推荐）平衡"), ["（推", "荐）", "平", "衡"])
        XCTAssertEqual(PanelTextAtoms.atoms("bank.example.com"), ["bank.example.com"])
        XCTAssertEqual(PanelTextAtoms.atoms(""), [])
    }

    // MARK: CompareCard

    private static let comparison = """
    {"id":"domain-risk","title":"域名风险模型",
     "live":{"version":1,"label":"v1 · 使用中","passed":4,"total":8,"avgScore":0.63},
     "candidate":{"version":2,"label":"v2 · 候选","passed":6,"total":8,"avgScore":0.80},
     "deltaPoints":25,
     "cases":[
      {"name":"bank","input":"bank.example","required":true,"live":{"pass":false,"score":0.42,"output":"flagged"},
       "candidate":{"pass":true,"score":0.91,"output":"benign"},"change":"fixed"},
      {"name":"dga","input":"x9q2.example","required":true,"live":{"pass":true,"score":0.9,"output":"flagged"},
       "candidate":{"pass":false,"score":0.3,"output":"benign"},"change":"regressed"},
      {"name":"plain","input":"news.example","required":false,"live":{"pass":true,"score":0.8,"output":"benign"},
       "candidate":{"pass":true,"score":0.85,"output":"benign"},"change":"unchanged-pass"},
      {"name":"hard","input":"q.example","required":false,"live":{"pass":false,"score":0.2,"output":"flagged"},
       "candidate":{"pass":false,"score":0.25,"output":"flagged"}}
     ],
     "blocking":["必需用例「dga」未通过"]}
    """

    func testCompareCardDecodesTheComparisonJSON() throws {
        let model = try XCTUnwrap(CompareCardModel.decode(Self.comparison))
        XCTAssertEqual(model.id, "domain-risk")
        XCTAssertEqual(model.live.percent, 50)
        XCTAssertEqual(model.candidate?.percent, 75)
        XCTAssertEqual(model.live.summary, "4/8 通过 · 平均 0.63")
        XCTAssertEqual(model.deltaPoints, 25)
        XCTAssertEqual(model.deltaText, "+25 分")
        XCTAssertEqual(model.spokenDelta, "提升 25 分")
        XCTAssertEqual(model.subtitle, "v1 与 v2 · 同样 4 个用例")
        XCTAssertEqual(model.blocking, ["必需用例「dga」未通过"])
        XCTAssertEqual(model.cases.map(\.change), [.fixed, .regressed, .unchangedPass, .unchangedFail],
                       "a missing change is derived from the two results")
        XCTAssertEqual(model.live.spoken, "v1 使用中，8 个中通过 4 个，平均 0.63")
    }

    func testCompareCardFilters() throws {
        let model = try XCTUnwrap(CompareCardModel.decode(Self.comparison))
        XCTAssertEqual(model.count(.all), 4)
        XCTAssertEqual(model.cases(.changed).map(\.name), ["bank", "dga"])
        XCTAssertEqual(model.cases(.failing).map(\.name), ["dga", "hard"], "failing in the candidate")
        XCTAssertEqual(model.title(.failing), "v2 未通过")
    }

    func testCompareCardWithoutACandidateShowsOneColumn() throws {
        let json = """
        {"id":"throttle","title":"限速检测参数",
         "live":{"version":1,"label":"v1 · 使用中","passed":2,"total":3,"avgScore":0.7},
         "cases":[{"name":"clean","input":"","required":true,"live":{"pass":true,"score":1,"output":"ok"}},
                  {"name":"loss","input":"","required":true,"live":{"pass":false,"score":0.2,"output":"no"}}]}
        """
        let model = try XCTUnwrap(CompareCardModel.decode(json))
        XCTAssertNil(model.candidate)
        XCTAssertNil(model.deltaPoints)
        XCTAssertNil(model.deltaText)
        XCTAssertEqual(model.blocking, [])
        XCTAssertEqual(model.subtitle, "v1 · 2 个用例")
        XCTAssertEqual(model.cases(.failing).map(\.name), ["loss"])
        XCTAssertEqual(model.title(.failing), "v1 未通过")
        XCTAssertEqual(model.cases.map(\.change), [.unchangedPass, .unchangedFail])
    }

    func testCompareCardDeltaWithoutAReportedValue() throws {
        let model = CompareCardModel(
            id: "x", title: "x",
            live: .init(version: 1, label: "v1", passed: 6, total: 8, avgScore: 0.7),
            candidate: .init(version: 2, label: "v2", passed: 5, total: 8, avgScore: 0.6),
            cases: []
        )
        XCTAssertEqual(model.deltaPoints, -12, "63 − 75, rounded percentages")
        XCTAssertEqual(model.deltaText, "−12 分")
        XCTAssertEqual(model.spokenDelta, "下降 12 分")
    }

    func testCompareCardRejectsOtherJSON() {
        XCTAssertNil(CompareCardModel.decode("[]"))
        XCTAssertNil(CompareCardModel.decode("{\"id\":\"x\"}"), "a live column is required")
    }
}
