import SwiftUI
public protocol Plottable {}
extension Int: Plottable {}
extension Double: Plottable {}
extension String: Plottable {}
extension Date: Plottable {}
public struct PlottableValue<Value: Plottable> {
    public static func value(_ label: LocalizedStringKey, _ value: Value) -> PlottableValue<Value> { PlottableValue() }
    @_disfavoredOverload public static func value<S: StringProtocol>(_ label: S, _ value: Value) -> PlottableValue<Value> { PlottableValue() }
}
public protocol ChartContent {}
@resultBuilder public struct ChartContentBuilder {
    public static func buildBlock<each C: ChartContent>(_ content: repeat each C) -> _ChartTuple { _ChartTuple() }
    public static func buildExpression<C: ChartContent>(_ c: C) -> C { c }
    public static func buildIf<C: ChartContent>(_ c: C?) -> _ChartTuple { _ChartTuple() }
    public static func buildEither<C: ChartContent>(first: C) -> _ChartTuple { _ChartTuple() }
    public static func buildEither<C: ChartContent>(second: C) -> _ChartTuple { _ChartTuple() }
}
public struct _ChartTuple: ChartContent {}
extension ForEach: ChartContent where Content: ChartContent {}
extension ForEach where Content: ChartContent {
    public init(_ data: Data, @ChartContentBuilder content: @escaping (Data.Element) -> Content) where ID == Data.Element.ID, Data.Element: Identifiable { self.init(_unsafe: ()) }
}
public enum InterpolationMethod { case linear, monotone, catmullRom, cardinal, stepStart, stepCenter, stepEnd }
public struct LineMark: ChartContent {
    public init<X: Plottable, Y: Plottable>(x: PlottableValue<X>, y: PlottableValue<Y>) {}
    public init<X: Plottable, Y: Plottable, S: Plottable>(x: PlottableValue<X>, y: PlottableValue<Y>, series: PlottableValue<S>) {}
}
public struct AreaMark: ChartContent {
    public init<X: Plottable, Y: Plottable>(x: PlottableValue<X>, y: PlottableValue<Y>) {}
    public init<X: Plottable, Y: Plottable, S: Plottable>(x: PlottableValue<X>, y: PlottableValue<Y>, series: PlottableValue<S>) {}
}
public struct _ChartMod: ChartContent {}
extension ChartContent {
    public func foregroundStyle<S: ShapeStyle>(_ style: S) -> _ChartMod { _ChartMod() }
    public func interpolationMethod(_ method: InterpolationMethod) -> _ChartMod { _ChartMod() }
    public func lineStyle(_ style: StrokeStyle) -> _ChartMod { _ChartMod() }
    public func opacity(_ o: Double) -> _ChartMod { _ChartMod() }
}
public struct Chart<Content: ChartContent>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(@ChartContentBuilder content: () -> Content) {}
}
public protocol ScaleDomain {}
extension ClosedRange: ScaleDomain where Bound: Plottable {}
public struct AxisMarkPosition { public static let automatic = AxisMarkPosition(), leading = AxisMarkPosition(), trailing = AxisMarkPosition(), top = AxisMarkPosition(), bottom = AxisMarkPosition() }
public struct AxisMarkValues { public static func automatic(desiredCount: Int? = nil) -> AxisMarkValues { AxisMarkValues() }; public static var automatic: AxisMarkValues { AxisMarkValues() } }
public struct AxisValue { public func `as`<P: Plottable>(_ type: P.Type) -> P? { nil }; public var index: Int { 0 }; public var count: Int { 0 } }
public protocol AxisMark {}
@resultBuilder public struct AxisMarkBuilder {
    public static func buildBlock<each C: AxisMark>(_ content: repeat each C) -> _AxisTuple { _AxisTuple() }
    public static func buildExpression<C: AxisMark>(_ c: C) -> C { c }
}
public struct _AxisTuple: AxisMark {}
public struct _AxisMod: AxisMark {}
extension AxisMark { public func foregroundStyle<S: ShapeStyle>(_ style: S) -> _AxisMod { _AxisMod() } }
public struct AxisGridLine: AxisMark { public init(centered: Bool? = nil, stroke: StrokeStyle? = nil) {} }
public struct AxisTick: AxisMark { public init(centered: Bool? = nil, length: CGFloat? = nil, stroke: StrokeStyle? = nil) {} }
public struct AxisValueLabel: AxisMark {
    public init() {}
    public init<C: View>(centered: Bool? = nil, anchor: UnitPoint? = nil, @ViewBuilder content: () -> C) {}
    public init(format: some FormatStyle) {}
}
public protocol AxisContent {}
public struct AxisMarks: AxisContent {
    public init(position: AxisMarkPosition = .automatic, values: AxisMarkValues = .automatic, @AxisMarkBuilder content: @escaping (AxisValue) -> some AxisMark) {}
    public init(position: AxisMarkPosition = .automatic, values: AxisMarkValues = .automatic) {}
}
@resultBuilder public struct AxisContentBuilder {
    public static func buildBlock<C: AxisContent>(_ c: C) -> C { c }
    public static func buildExpression<C: AxisContent>(_ c: C) -> C { c }
}
extension View {
    public func chartXScale(domain: some ScaleDomain) -> some View { _V() }
    public func chartYScale(domain: some ScaleDomain) -> some View { _V() }
    public func chartXAxis(_ visibility: Visibility) -> some View { _V() }
    public func chartYAxis(_ visibility: Visibility) -> some View { _V() }
    public func chartLegend(_ visibility: Visibility) -> some View { _V() }
    public func chartXAxis<C: AxisContent>(@AxisContentBuilder content: () -> C) -> some View { _V() }
    public func chartYAxis<C: AxisContent>(@AxisContentBuilder content: () -> C) -> some View { _V() }
    public func chartPlotStyle<C: View>(content: @escaping (ChartPlotContent) -> C) -> some View { _V() }
}
public struct ChartPlotContent: View { public typealias Body = Never; public var body: Never { fatalError() } }
