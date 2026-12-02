import Foundation
import XCTest
@testable import Cuven

/// The pure geometry and timing behind the speed test's motion components (SPEC10 §1 and §3).
final class SpeedTestUIGeometryTests: XCTestCase {
    // MARK: Brief

    func testTimingsMatchTheOwnersBrief() {
        XCTAssertEqual(SpeedMotionTiming.press, 0.10, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.pressScale, 0.97, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.slideReturn, 0.28, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.glyphCrossFade, 0.16, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.holdAfterResult, 1.2, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.digitCrossFade, 0.12, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.segmentGrowth, 0.20, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.rescale, 0.24, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.boundary, 0.18, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.expand, 0.26, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.resultsFadeOut, 0.16, accuracy: 1e-9)
        XCTAssertEqual(SpeedMotionTiming.blurInRadius, 2, accuracy: 1e-9)
        XCTAssertEqual(SlideGeometry.band, 24)
        XCTAssertEqual(SlideGeometry.maxBlur, 4)
        XCTAssertEqual(SlideGeometry.triggerFraction, 0.85, accuracy: 1e-9)
    }

    // MARK: Slide to start

    func testTravelAndClampedDragOffset() {
        // A 343 pt capsule, a 56 pt knob, 8 pt inset.
        let travel = SlideGeometry.travel(trackWidth: 343, knobDiameter: 56, inset: 8)
        XCTAssertEqual(travel, 271)
        XCTAssertEqual(SlideGeometry.travel(trackWidth: 50, knobDiameter: 56, inset: 8), 0)
        XCTAssertEqual(SlideGeometry.travel(trackWidth: .nan, knobDiameter: 56, inset: 8), 0)

        // The knob follows the finger exactly inside the track and stops at both ends.
        XCTAssertEqual(SlideGeometry.offset(translation: 120.5, travel: travel), 120.5)
        XCTAssertEqual(SlideGeometry.offset(translation: -30, travel: travel), 0)
        XCTAssertEqual(SlideGeometry.offset(translation: 400, travel: travel), travel)
        XCTAssertEqual(SlideGeometry.offset(translation: .infinity, travel: travel), 0)
        XCTAssertEqual(SlideGeometry.offset(translation: 40, travel: 0), 0)

        XCTAssertEqual(SlideGeometry.progress(offset: travel / 2, travel: travel), 0.5, accuracy: 1e-9)
        XCTAssertEqual(SlideGeometry.progress(offset: 999, travel: travel), 1)
        XCTAssertEqual(SlideGeometry.progress(offset: 10, travel: 0), 0)
    }

    func testTriggerAtEightyFivePercent() {
        let travel: CGFloat = 200
        XCTAssertFalse(SlideGeometry.triggers(offset: 0, travel: travel))
        XCTAssertFalse(SlideGeometry.triggers(offset: 169.9, travel: travel))
        XCTAssertTrue(SlideGeometry.triggers(offset: 170, travel: travel))
        XCTAssertTrue(SlideGeometry.triggers(offset: 200, travel: travel))
        XCTAssertFalse(SlideGeometry.triggers(offset: 0, travel: 0), "no track yet: never start")
        XCTAssertFalse(SlideGeometry.triggers(offset: .nan, travel: travel))
    }

    func testGlyphBandBlurAndOpacity() {
        // Far from the knob: sharp.
        XCTAssertEqual(SlideGeometry.glyphEffect(distance: 24), .sharp)
        XCTAssertEqual(SlideGeometry.glyphEffect(distance: 300), .sharp)
        // At (or behind) the knob's front: 4 pt blur, transparent.
        XCTAssertEqual(SlideGeometry.glyphEffect(distance: 0), SlideGeometry.GlyphEffect(blur: 4, opacity: 0))
        XCTAssertEqual(SlideGeometry.glyphEffect(distance: -50), SlideGeometry.GlyphEffect(blur: 4, opacity: 0))
        // Half way: half blur, half opacity.
        let middle = SlideGeometry.glyphEffect(distance: 12)
        XCTAssertEqual(middle.blur, 2, accuracy: 1e-9)
        XCTAssertEqual(middle.opacity, 0.5, accuracy: 1e-9)
        XCTAssertEqual(SlideGeometry.glyphEffect(distance: .nan), .sharp)

        // Monotone across the band: the closer, the softer; blur and opacity move together.
        var previous = SlideGeometry.glyphEffect(distance: 24)
        for step in stride(from: CGFloat(23.5), through: 0, by: -0.5) {
            let effect = SlideGeometry.glyphEffect(distance: step)
            XCTAssertGreaterThanOrEqual(effect.blur, previous.blur)
            XCTAssertLessThanOrEqual(effect.opacity, previous.opacity)
            XCTAssertEqual(Double(effect.blur / SlideGeometry.maxBlur) + effect.opacity, 1, accuracy: 1e-9)
            previous = effect
        }
        // No visible edge where the band starts: the change just inside it is tiny.
        XCTAssertLessThan(SlideGeometry.glyphEffect(distance: 23.5).blur, 0.01)
    }

    func testGlyphsAreSharpAtRestAndRestoreAlongTheSamePath() {
        // The control's geometry: the text starts 16 pt in front of the knob, so at rest the
        // knob's front is at −16 in the text's coordinates. A narrow Latin first letter (center
        // 5 pt into the text) is sharp before the finger moves.
        let gap: CGFloat = 16
        for midX in [CGFloat(5), 10, 30, 120] {
            XCTAssertEqual(SlideGeometry.glyphEffect(glyphMidX: midX, knobFront: -gap, knobOffset: 0), .sharp, "glyph at \(midX)")
        }
        // A glyph is gone once the knob's front reaches its center, whatever the path.
        XCTAssertEqual(SlideGeometry.glyphEffect(glyphMidX: 50, knobFront: 50, knobOffset: 66).opacity, 0)
        // Dragging back restores exactly what dragging forward took away: the effect is a
        // function of the knob's position only.
        for offset in stride(from: CGFloat(0), through: 200, by: 7) {
            let forward = SlideGeometry.glyphEffect(glyphMidX: 60, knobFront: offset - gap, knobOffset: offset)
            let back = SlideGeometry.glyphEffect(glyphMidX: 60, knobFront: offset - gap, knobOffset: offset)
            XCTAssertEqual(forward, back)
        }
        // Past the rest cushion the band is the full 24 pt in front of the knob.
        XCTAssertEqual(SlideGeometry.glyphEffect(glyphMidX: 100, knobFront: 76, knobOffset: 92), .sharp)
        XCTAssertLessThan(SlideGeometry.glyphEffect(glyphMidX: 100, knobFront: 77, knobOffset: 93).opacity, 1)
    }

    func testStagesFollowTheEngine() {
        // A slide (or VoiceOver) starts the test; the engine reports its phases.
        var stage = SlideStage.rest
        XCTAssertEqual(stage.next(for: .latency), .running)
        stage = .running
        for phase: SpeedTestPhase in [.latency, .download, .upload, .packetLoss] {
            XCTAssertEqual(stage.next(for: phase), .running)
        }
        XCTAssertEqual(stage.next(for: .finished), .outcome(.finished))
        XCTAssertEqual(stage.next(for: .stopped), .outcome(.stopped))
        XCTAssertEqual(stage.next(for: .failed("无法连接测速服务器")), .outcome(.failed("无法连接测速服务器")))
        XCTAssertEqual(stage.next(for: .idle), .rest)

        // Outcomes only follow a running test: a control that appears after one stays at rest.
        XCTAssertEqual(SlideStage.rest.next(for: .finished), .rest)
        XCTAssertEqual(SlideStage.rest.next(for: .stopped), .rest)
        XCTAssertEqual(SlideStage.initial(for: .finished), .rest)
        XCTAssertEqual(SlideStage.initial(for: .upload), .running)
        // A new test during the hold takes the knob straight back to running.
        XCTAssertEqual(SlideStage.outcome(.finished).next(for: .latency), .running)
        XCTAssertEqual(SlideStage.outcome(.stopped).next(for: .idle), .outcome(.stopped))
    }

    func testHoldsLabelsAndTitles() {
        XCTAssertNil(SlideStage.rest.holdBeforeReturn)
        XCTAssertNil(SlideStage.running.holdBeforeReturn)
        // Finished: the ring completes (0.2 s), cross-fades into the checkmark (0.16 s), then 1.2 s.
        XCTAssertEqual(SlideStage.outcome(.finished).holdBeforeReturn ?? 0, 1.56, accuracy: 1e-9)
        XCTAssertEqual(SlideStage.outcome(.stopped).holdBeforeReturn ?? 0, 1.2, accuracy: 1e-9)
        XCTAssertEqual(SlideStage.outcome(.failed("x")).holdBeforeReturn ?? 0, 2.4, accuracy: 1e-9)

        XCTAssertNil(SlideStage.rest.statusText)
        XCTAssertEqual(SlideStage.running.statusText, "正在测速")
        XCTAssertEqual(SlideStage.outcome(.finished).statusText, "测速完成")
        XCTAssertEqual(SlideStage.outcome(.stopped).statusText, "已停止")
        XCTAssertEqual(SlideStage.outcome(.failed("无法连接测速服务器")).statusText, "无法连接测速服务器")
        XCTAssertEqual(SlideStage.outcome(.failed("")).statusText, "测速失败")

        XCTAssertEqual(SlideStage.rest.accessibilityLabel, "开始测速")
        XCTAssertEqual(SlideStage.running.accessibilityLabel, "停止测速")
        XCTAssertEqual(SlideStage.outcome(.finished).accessibilityLabel, "开始测速")

        XCTAssertEqual(SlideStage.title(for: .idle), "滑动以启动")
        XCTAssertEqual(SlideStage.title(for: .finished), "滑动以重新测速")
        XCTAssertEqual(SlideStage.title(for: .stopped), "滑动以重新测速")
        XCTAssertNil(SlideStage.announcement(for: .idle))
        XCTAssertEqual(SlideStage.announcement(for: .download), "正在测下载速度")
        XCTAssertEqual(SlideStage.announcement(for: .failed("无法连接测速服务器")), "测速失败，无法连接测速服务器")
        XCTAssertTrue(SlideStage.isTesting(.packetLoss))
        XCTAssertFalse(SlideStage.isTesting(.stopped))
    }

    // MARK: Per-glyph layout

    func testBreakOpportunities() {
        // Between CJK characters, never inside a Latin word, after spaces.
        XCTAssertEqual(GlyphBreaks.opportunities(in: Array("滑动以")), [false, true, true])
        XCTAssertEqual(GlyphBreaks.opportunities(in: Array("ab c")), [false, false, false, true])
        XCTAssertEqual(GlyphBreaks.opportunities(in: Array("东京a")), [false, true, true])
        XCTAssertEqual(GlyphBreaks.opportunities(in: []), [])
        XCTAssertTrue(GlyphBreaks.isWide("测"))
        XCTAssertTrue(GlyphBreaks.isWide("，"))
        XCTAssertFalse(GlyphBreaks.isWide("D"))
        XCTAssertFalse(GlyphBreaks.isWide("·"))
    }

    func testGlyphFlowWrapsWholeWords() {
        let glyph = CGSize(width: 10, height: 20)
        // "ab cd" in 35 pt: "ab " fits (30), "cd" (20) moves to the next row as a whole.
        let text = Array("ab cd")
        let result = GlyphFlowArrangement.arrange(sizes: Array(repeating: glyph, count: text.count),
                                                  breaks: GlyphBreaks.opportunities(in: text), width: 35)
        XCTAssertEqual(result.frames.map(\.origin), [
            CGPoint(x: 0, y: 0), CGPoint(x: 10, y: 0), CGPoint(x: 20, y: 0),
            CGPoint(x: 0, y: 20), CGPoint(x: 10, y: 20),
        ])
        XCTAssertEqual(result.size, CGSize(width: 30, height: 40))

        // Unbounded: one row.
        let single = GlyphFlowArrangement.arrange(sizes: Array(repeating: glyph, count: 5), breaks: [false, true, true, true, true], width: nil)
        XCTAssertEqual(single.size, CGSize(width: 50, height: 20))

        // A word wider than the row breaks between its glyphs rather than overflowing.
        let long = GlyphFlowArrangement.arrange(sizes: Array(repeating: glyph, count: 4), breaks: [false, false, false, false], width: 25)
        XCTAssertEqual(long.frames.map(\.origin.y), [0, 0, 20, 20])
        XCTAssertEqual(GlyphFlowArrangement.arrange(sizes: [], breaks: [], width: 10).size, .zero)
    }

    // MARK: Curve

    func testMonotoneCurveNeverOvershootsAndIsMonotonePerSegment() {
        var generator = SeededGenerator(seed: 7)
        for _ in 0..<200 {
            let count = Int.random(in: 2...30, using: &generator)
            var x: CGFloat = 0
            let points: [CGPoint] = (0..<count).map { _ in
                x += CGFloat.random(in: 0.2...1, using: &generator)
                return CGPoint(x: x, y: CGFloat.random(in: 0...100, using: &generator).rounded() / (Bool.random(using: &generator) ? 1 : 4))
            }
            let segments = MonotoneCurve.segments(through: points)
            XCTAssertEqual(segments.count, count - 1)
            for (index, segment) in segments.enumerated() {
                XCTAssertEqual(segment.p0, points[index])
                XCTAssertEqual(segment.p1, points[index + 1])
                let low = min(segment.p0.y, segment.p1.y) - 1e-9
                let high = max(segment.p0.y, segment.p1.y) + 1e-9
                var previous = segment.p0
                for step in 1...40 {
                    let point = segment.point(at: CGFloat(step) / 40)
                    XCTAssertGreaterThanOrEqual(point.y, low, "overshoot below")
                    XCTAssertLessThanOrEqual(point.y, high, "overshoot above")
                    XCTAssertGreaterThan(point.x, previous.x - 1e-9, "x goes back")
                    if segment.p1.y >= segment.p0.y {
                        XCTAssertGreaterThanOrEqual(point.y, previous.y - 1e-6, "not monotone")
                    } else {
                        XCTAssertLessThanOrEqual(point.y, previous.y + 1e-6, "not monotone")
                    }
                    previous = point
                }
            }
        }
    }

    func testAppendingASampleNeverMovesWhatIsDrawn() {
        var generator = SeededGenerator(seed: 11)
        var points: [CGPoint] = []
        var drawn: [CubicSegment] = []
        for index in 0..<40 {
            points.append(CGPoint(x: CGFloat(index) * 0.5 + 0.5, y: CGFloat.random(in: 0...60, using: &generator)))
            let segments = MonotoneCurve.segments(through: points)
            XCTAssertEqual(Array(segments.prefix(drawn.count)), drawn, "segment moved after sample \(index)")
            drawn = segments
        }
    }

    func testStraightRampStaysStraightAndPlateauStaysFlat() {
        let ramp = (0..<5).map { CGPoint(x: CGFloat($0), y: CGFloat($0) * 10) }
        for segment in MonotoneCurve.segments(through: ramp) {
            let middle = segment.point(at: 0.5)
            XCTAssertEqual(middle.y, (segment.p0.y + segment.p1.y) / 2, accuracy: 1e-9)
        }
        let flat = MonotoneCurve.segments(through: [CGPoint(x: 0, y: 30), CGPoint(x: 1, y: 30), CGPoint(x: 2, y: 30)])
        XCTAssertTrue(flat.allSatisfy { $0.c1.y == 30 && $0.c2.y == 30 })
    }

    func testSanitizedDropsBadAndOutOfOrderPoints() {
        let points = [CGPoint(x: 0.5, y: 1), CGPoint(x: 0.5, y: 2), CGPoint(x: CGFloat.nan, y: 1),
                      CGPoint(x: 1, y: CGFloat.infinity), CGPoint(x: 0.2, y: 3), CGPoint(x: 1.5, y: 4)]
        XCTAssertEqual(MonotoneCurve.sanitized(points), [CGPoint(x: 0.5, y: 1), CGPoint(x: 1.5, y: 4)])
        XCTAssertTrue(MonotoneCurve.segments(through: [CGPoint(x: 0, y: 0)]).isEmpty)
    }

    func testSplitAndParameterAtX() {
        let segment = CubicSegment(p0: CGPoint(x: 0, y: 0), c1: CGPoint(x: 1, y: 3), c2: CGPoint(x: 2, y: 3), p1: CGPoint(x: 3, y: 6))
        let (left, right) = segment.split(at: 0.3)
        XCTAssertEqual(left.p0, segment.p0)
        XCTAssertEqual(right.p1, segment.p1)
        XCTAssertEqual(left.p1.x, segment.point(at: 0.3).x, accuracy: 1e-9)
        XCTAssertEqual(left.p1.y, segment.point(at: 0.3).y, accuracy: 1e-9)
        XCTAssertEqual(left.p1, right.p0)
        // The left part traces the same curve.
        XCTAssertEqual(left.point(at: 0.5).x, segment.point(at: 0.15).x, accuracy: 1e-9)
        XCTAssertEqual(left.point(at: 0.5).y, segment.point(at: 0.15).y, accuracy: 1e-9)

        let t = segment.parameter(atX: 1.7)
        XCTAssertEqual(segment.point(at: t).x, 1.7, accuracy: 1e-6)
        XCTAssertEqual(segment.parameter(atX: -1), 0)
        XCTAssertEqual(segment.parameter(atX: 9), 1)
    }

    func testRevealGrowsOnlyTheNewestSegment() {
        let points = (0..<4).map { CGPoint(x: CGFloat($0) * 10, y: CGFloat([0, 5, 2, 8][$0])) }
        let segments = MonotoneCurve.segments(through: points)

        // Before the 4th sample grows (visible 3): three dots, two segments, no tip.
        let before = CurveReveal(points: points, segments: segments, visible: 3, mode: .grow)
        XCTAssertEqual(before.dots, Array(points.prefix(3)))
        XCTAssertEqual(before.segments, Array(segments.prefix(2)))
        XCTAssertNil(before.tip)

        // Half way: the same complete segments, plus the left half (by x) of the newest one.
        let half = CurveReveal(points: points, segments: segments, visible: 3.5, mode: .grow)
        XCTAssertEqual(Array(half.segments.prefix(2)), Array(segments.prefix(2)))
        XCTAssertEqual(half.segments.count, 3)
        XCTAssertEqual(half.segments[2].p0, points[2])
        XCTAssertEqual(half.tip?.x ?? 0, 25, accuracy: 1e-6)
        XCTAssertEqual(half.dots, Array(points.prefix(3)))

        // Done: every segment and dot.
        let done = CurveReveal(points: points, segments: segments, visible: 4, mode: .grow)
        XCTAssertEqual(done.segments, segments)
        XCTAssertEqual(done.dots, points)
        XCTAssertNil(done.tip)

        // The first sample: only its dot, growing in.
        let first = CurveReveal(points: [points[0]], segments: [], visible: 0.4, mode: .grow)
        XCTAssertEqual(first.appearingDotScale ?? 0, 0.4, accuracy: 1e-9)
        XCTAssertTrue(first.dots.isEmpty)

        // Reduce Motion: settled plus the newest whole segment, faded by the caller.
        let settled = CurveReveal(points: points, segments: segments, visible: 3.5, mode: .settled)
        XCTAssertEqual(settled.segments, Array(segments.prefix(2)))
        XCTAssertNil(settled.tip)
        let newest = CurveReveal(points: points, segments: segments, visible: 3.5, mode: .newest)
        XCTAssertEqual(newest.segments, [segments[2]])
        XCTAssertEqual(newest.dots, [points[3]])
        XCTAssertEqual(CurveReveal(points: points, segments: segments, visible: 4, mode: .newest), CurveReveal(points: [], segments: [], visible: 0, mode: .newest))
        XCTAssertTrue(CurveReveal(points: [], segments: [], visible: 3, mode: .grow).dots.isEmpty)
    }

    func testNiceCeilingAndDomain() {
        XCTAssertEqual(ChartScale.niceCeiling(24.5), 25, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.niceCeiling(6.725), 8, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.niceCeiling(100), 100, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.niceCeiling(101), 120, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.niceCeiling(0.375), 0.4, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.niceCeiling(9.1), 10, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.niceCeiling(0), ChartScale.emptyDomain)
        XCTAssertEqual(ChartScale.niceCeiling(.nan), ChartScale.emptyDomain)

        // 1.1 × the largest sample (VISUAL11 C18): figure 1's 19.6 Mbps peak gets a 25 Mbps
        // ceiling, its 5.38 Mbps upload a 6 Mbps one.
        XCTAssertEqual(ChartScale.domain(forMaximum: 19.6), 25, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.domain(forMaximum: 5.38), 6, accuracy: 1e-9)
        XCTAssertEqual(ChartScale.domain(forMaximum: 0), ChartScale.emptyDomain)

        // As samples arrive the domain only grows, and it always leaves headroom.
        var generator = SeededGenerator(seed: 3)
        var maximum = 0.0
        var domain = ChartScale.domain(forMaximum: 0)
        for _ in 0..<300 {
            maximum = max(maximum, Double.random(in: 0...900, using: &generator))
            let next = ChartScale.domain(forMaximum: maximum)
            XCTAssertGreaterThanOrEqual(next, domain)
            XCTAssertGreaterThanOrEqual(next, maximum * 1.1 * (1 - 1e-9))
            domain = next
        }
    }

    func testChartMappingClampsToTheFixedDomain() {
        let mapping = ChartMapping(rect: CGRect(x: 3, y: 3, width: 100, height: 50), duration: 10, yMax: 25)
        XCTAssertEqual(mapping.x(0), 3)
        XCTAssertEqual(mapping.x(5), 53)
        XCTAssertEqual(mapping.x(12), 103)
        XCTAssertEqual(mapping.y(0), 53)
        XCTAssertEqual(mapping.y(25), 3)
        XCTAssertEqual(mapping.y(50), 3)
        XCTAssertEqual(mapping.y(-1), 53)
        XCTAssertEqual(mapping.point(CGPoint(x: 10, y: 12.5)), CGPoint(x: 103, y: 28))
        XCTAssertEqual(ChartMapping(rect: .zero, duration: 0, yMax: 0).point(CGPoint(x: 4, y: 4)), .zero)
    }

    // MARK: Readings

    func testDigitLayoutKeepsThePointAndUnitStillWhileLive() {
        // 19.6 → 8.42 → 21.3: the union layout has two integer and two fraction slots.
        var layout = DigitSlotLayout(text: "19.6")
        layout = layout.union(DigitSlotLayout(text: "8.42"))
        layout = layout.union(DigitSlotLayout(text: "21.3"))
        XCTAssertEqual(layout, DigitSlotLayout(integerSlots: 2, fractionSlots: 2))

        let cells = layout.cells(for: "8.42")
        XCTAssertEqual(cells.map(\.id), [-2, -1, 0, 1, 2])
        XCTAssertEqual(cells.map(\.character), [nil, "8", ".", "4", "2"])
        XCTAssertEqual(cells.map(\.isPoint), [false, false, true, false, false])
        XCTAssertEqual(layout.cells(for: "21.3").map(\.character), ["2", "1", ".", "3", nil])

        // The slots keep their ids, so 19.6 → 19.8 changes exactly one cell.
        let old = layout.cells(for: "19.6"), new = layout.cells(for: "19.8")
        XCTAssertEqual(zip(old, new).filter { $0.0 != $0.1 }.map(\.0.id), [1])

        // A whole number keeps the point's slot empty, so the unit does not move back.
        XCTAssertEqual(layout.cells(for: "123").map(\.character), ["1", "2", "3", nil, nil, nil])
        XCTAssertEqual(layout.cells(for: "123").count, 6)

        // The exact layout when the reading has settled.
        XCTAssertEqual(DigitSlotLayout(text: "123"), DigitSlotLayout(integerSlots: 3, fractionSlots: 0))
        XCTAssertEqual(DigitSlotLayout(text: "123").cells(for: "123").map(\.id), [-3, -2, -1])
        XCTAssertEqual(DigitSlotLayout(text: "5.38").cells(for: "5.38").map(\.character), ["5", ".", "3", "8"])
    }

    // MARK: Packet loss

    func testLossBarBoundaryAndNarrowRedStrip() {
        XCTAssertNil(LossBarGeometry.receivedFraction(received: 0, lost: 0))
        XCTAssertEqual(LossBarGeometry.receivedFraction(received: 970, lost: 30) ?? 0, 0.97, accuracy: 1e-12)

        // 97 %: the green ends at 97 % of the width minus the seam, the red strip fills the rest.
        let widths = LossBarGeometry.widths(fraction: 0.97, width: 301)
        XCTAssertEqual(widths.received, 291, accuracy: 1e-9)
        XCTAssertEqual(widths.lost, 9, accuracy: 1e-9)
        XCTAssertEqual(widths.received + widths.lost + LossBarGeometry.seam, 301, accuracy: 1e-9)

        // One lost packet in a thousand is still a visible strip; nothing lost is all green.
        let one = LossBarGeometry.widths(fraction: 0.999, width: 300)
        XCTAssertEqual(one.lost, LossBarGeometry.minimumPart, accuracy: 1e-9)
        XCTAssertEqual(LossBarGeometry.widths(fraction: 1, width: 300).lost, 0)
        XCTAssertEqual(LossBarGeometry.widths(fraction: 0, width: 300).received, 0)
        XCTAssertEqual(LossBarGeometry.widths(fraction: 0.001, width: 300).received, LossBarGeometry.minimumPart, accuracy: 1e-9)
        XCTAssertEqual(LossBarGeometry.widths(fraction: 0.5, width: 0).received, 0)

        // The boundary only moves one way as the green share falls.
        var last = CGFloat.infinity
        for share in stride(from: 0.999, through: 0.001, by: -0.01) {
            let received = LossBarGeometry.widths(fraction: share, width: 320).received
            XCTAssertLessThanOrEqual(received, last)
            last = received
        }
    }

    func testPercentNeverRoundsToTheEnds() {
        XCTAssertEqual(LossBarGeometry.percentNumber(0.97), "97")
        XCTAssertEqual(LossBarGeometry.percentNumber(1), "100")
        XCTAssertEqual(LossBarGeometry.percentNumber(0), "0")
        XCTAssertEqual(LossBarGeometry.percentNumber(0.9995), "99.9")
        XCTAssertEqual(LossBarGeometry.percentNumber(0.9991), "99.9")
        XCTAssertEqual(LossBarGeometry.percentNumber(0.99), "99")
        XCTAssertEqual(LossBarGeometry.percentNumber(0.0004), "0.1")
        XCTAssertEqual(LossBarGeometry.percentNumber(0.003), "0.3")
        XCTAssertEqual(LossBarGeometry.percentNumber(0.0099), "1")
        XCTAssertEqual(LossBarGeometry.percentNumber(0.125), "13")
        XCTAssertEqual(LossBarGeometry.percentNumber(.nan), "–")
    }

    func testRevealBandAndBlur() {
        XCTAssertEqual(RevealGeometry.edgeBlur(progress: 0), RevealGeometry.maxBlur)
        XCTAssertEqual(RevealGeometry.edgeBlur(progress: 1), 0)
        XCTAssertEqual(RevealGeometry.edgeBlur(progress: 0.5), RevealGeometry.maxBlur / 2, accuracy: 1e-9)
        XCTAssertEqual(RevealGeometry.edgeBlur(progress: 3), 0)

        let stops = RevealGeometry.bandStops(progress: 0.5, height: 240)
        XCTAssertEqual(stops.edge, 0.5)
        XCTAssertEqual(stops.fadeStart, 0.4, accuracy: 1e-9)
        XCTAssertEqual(RevealGeometry.bandStops(progress: 0.05, height: 240).fadeStart, 0)
        XCTAssertEqual(RevealGeometry.bandStops(progress: 0.5, height: 0).fadeStart, 0.5)
    }

    // MARK: Text

    func testFormatting() {
        XCTAssertEqual(SpeedTestUIFormat.grouped(1000), "1,000")
        XCTAssertEqual(SpeedTestUIFormat.grouped(999), "999")
        XCTAssertEqual(SpeedTestUIFormat.grouped(1234567), "1,234,567")
        XCTAssertEqual(SpeedTestUIFormat.grouped(0), "0")
        XCTAssertEqual(SpeedTestUIFormat.countCaption(measured: 1000, total: 1000), "(1,000/1,000)")
        XCTAssertEqual(SpeedTestUIFormat.countCaption(measured: 37, total: 1000), "(37/1,000)")

        XCTAssertEqual(SpeedTestUIFormat.megabytes(0), "0 MB")
        XCTAssertEqual(SpeedTestUIFormat.megabytes(1), "0.1 MB")
        XCTAssertEqual(SpeedTestUIFormat.megabytes(420_000), "0.4 MB")
        XCTAssertEqual(SpeedTestUIFormat.megabytes(5_200_000), "5.2 MB")
        XCTAssertEqual(SpeedTestUIFormat.megabytes(12_000_000), "12 MB")
        XCTAssertEqual(SpeedTestUIFormat.megabytes(123_400_000), "123 MB")
        XCTAssertEqual(SpeedTestUIFormat.megabytes(1_240_000_000), "1.2 GB")

        // The figures' readings.
        XCTAssertEqual(SpeedTestUIFormat.mbps(19.6), "19.6")
        XCTAssertEqual(SpeedTestUIFormat.mbps(5.38), "5.38")
        XCTAssertEqual(SpeedTestUIFormat.mbps(123.4), "123")
        XCTAssertEqual(SpeedTestUIFormat.mbps(9.999), "10.0")
        XCTAssertEqual(SpeedTestUIFormat.mbps(0.5), "0.50")
        XCTAssertEqual(SpeedTestUIFormat.mbps(0), "0")
        XCTAssertEqual(SpeedTestUIFormat.milliseconds(117.2), "117")
        XCTAssertEqual(SpeedTestUIFormat.milliseconds(24.6), "24.6")
        XCTAssertEqual(SpeedTestUIFormat.milliseconds(5.5), "5.5")
        XCTAssertEqual(SpeedTestUIFormat.milliseconds(23), "23.0")
    }

    func testExplanations() {
        XCTAssertTrue(SpeedInfoTopic.download.body.contains("第 90 百分位"))
        XCTAssertTrue(SpeedInfoTopic.upload.body.contains("第 90 百分位"))
        XCTAssertTrue(SpeedInfoTopic.latency.body.contains("↓"))
        XCTAssertTrue(SpeedInfoTopic.jitter.body.contains("相邻"))
        let loss = SpeedInfoTopic.packetLoss(target: "1.1.1.1:53").body
        XCTAssertTrue(loss.contains("1.1.1.1:53"))
        XCTAssertTrue(loss.contains("1,000"))
        XCTAssertTrue(loss.contains("3 秒"))
        XCTAssertTrue(SpeedInfoTopic.packetLoss(target: "10.8.0.1:53").body.contains("10.8.0.1:53"))
        XCTAssertEqual(SpeedInfoTopic.packetLoss(target: "x").title, "丢包")
    }
}

/// A small deterministic generator (SplitMix64), so the property tests are reproducible.
private struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
