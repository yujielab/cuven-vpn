@_exported import Foundation
@_exported import Combine
@_exported import Observation
@_exported import UIKit

// MARK: Core
@MainActor @preconcurrency public protocol View {
    associatedtype Body: View
    @ViewBuilder @MainActor @preconcurrency var body: Self.Body { get }
}
extension Never: View { public typealias Body = Never; public var body: Never { fatalError() } }
public struct _V: View { public typealias Body = Never; public var body: Never { fatalError() }; nonisolated public init() {} }
public struct EmptyView: View { public typealias Body = Never; public var body: Never { fatalError() }; nonisolated public init() {} }
public struct AnyView: View { public typealias Body = Never; public var body: Never { fatalError() }; public init<V: View>(_ view: V) {}; public init<V: View>(erasing view: V) {} }
public struct TupleView<T>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(_ value: T) {} }
public struct _ConditionalContent<T: View, F: View>: View { public typealias Body = Never; public var body: Never { fatalError() } ; init() {} }
extension Optional: View where Wrapped: View { public typealias Body = Never; public var body: Never { fatalError() } }

@resultBuilder public struct ViewBuilder {
    public static func buildExpression<C: View>(_ content: C) -> C { content }
    public static func buildBlock() -> EmptyView { EmptyView() }
    public static func buildBlock<C: View>(_ content: C) -> C { content }
    public static func buildBlock<each C: View>(_ content: repeat each C) -> TupleView<(repeat each C)> { TupleView((repeat each content)) }
    public static func buildIf<C: View>(_ content: C?) -> C? { content }
    public static func buildEither<T: View, F: View>(first: T) -> _ConditionalContent<T, F> { _ConditionalContent() }
    public static func buildEither<T: View, F: View>(second: F) -> _ConditionalContent<T, F> { _ConditionalContent() }
    public static func buildLimitedAvailability<C: View>(_ content: C) -> AnyView { AnyView(content) }
}

public protocol ViewModifier {
    associatedtype Body: View
    typealias Content = _ViewModifier_Content<Self>
    @ViewBuilder @MainActor func body(content: Self.Content) -> Self.Body
}
public struct _ViewModifier_Content<M: ViewModifier>: View { public typealias Body = Never; public var body: Never { fatalError() } }
public struct ModifiedContent<C, M>: View { public typealias Body = Never; public var body: Never { fatalError() } }
extension View {
    public func modifier<M: ViewModifier>(_ modifier: M) -> ModifiedContent<Self, M> { fatalError() }
}

// MARK: Geometry & basics
public struct Angle: Hashable, Sendable {
    public var radians: Double; public var degrees: Double
    public init(degrees: Double) { self.degrees = degrees; radians = 0 }
    public init(radians: Double) { self.radians = radians; degrees = 0 }
    public static func degrees(_ d: Double) -> Angle { Angle(degrees: d) }
    public static func radians(_ r: Double) -> Angle { Angle(radians: r) }
    public static var zero: Angle { Angle(degrees: 0) }
}
public struct UnitPoint: Hashable, Sendable {
    public var x: CGFloat; public var y: CGFloat
    public init(x: CGFloat, y: CGFloat) { self.x = x; self.y = y }
    public static let zero = UnitPoint(x: 0, y: 0), center = UnitPoint(x: 0.5, y: 0.5), leading = UnitPoint(x: 0, y: 0.5), trailing = UnitPoint(x: 1, y: 0.5), top = UnitPoint(x: 0.5, y: 0), bottom = UnitPoint(x: 0.5, y: 1), topLeading = UnitPoint(x: 0, y: 0), topTrailing = UnitPoint(x: 1, y: 0), bottomLeading = UnitPoint(x: 0, y: 1), bottomTrailing = UnitPoint(x: 1, y: 1)
}
public enum Edge: Int8, CaseIterable, Hashable, Sendable {
    case top, leading, bottom, trailing
    public struct Set: OptionSet, Sendable, Hashable {
        public let rawValue: Int8; public init(rawValue: Int8) { self.rawValue = rawValue }
        public init(_ e: Edge) { rawValue = 1 << e.rawValue }
        public static let top = Set(.top), leading = Set(.leading), bottom = Set(.bottom), trailing = Set(.trailing), all = Set(rawValue: 15), horizontal = Set(rawValue: 10), vertical = Set(rawValue: 5)
    }
}
public enum HorizontalEdge: Int8, CaseIterable, Hashable, Sendable { case leading, trailing }
public enum VerticalEdge: Int8, CaseIterable, Hashable, Sendable { case top, bottom }
public struct EdgeInsets: Equatable, Sendable {
    public var top: CGFloat, leading: CGFloat, bottom: CGFloat, trailing: CGFloat
    public init(top: CGFloat, leading: CGFloat, bottom: CGFloat, trailing: CGFloat) { self.top = top; self.leading = leading; self.bottom = bottom; self.trailing = trailing }
    public init() { self.init(top: 0, leading: 0, bottom: 0, trailing: 0) }
}
public enum Axis: Int8, CaseIterable, Hashable, Sendable {
    case horizontal, vertical
    public struct Set: OptionSet, Sendable { public let rawValue: Int8; public init(rawValue: Int8) { self.rawValue = rawValue }; public static let horizontal = Set(rawValue: 1), vertical = Set(rawValue: 2) }
}
public struct HorizontalAlignment: Equatable, Sendable {
    public static let leading = HorizontalAlignment(), center = HorizontalAlignment(), trailing = HorizontalAlignment(), listRowSeparatorLeading = HorizontalAlignment(), listRowSeparatorTrailing = HorizontalAlignment()
    public init(_ id: any AlignmentID.Type) {}
    init() {}
}
public struct VerticalAlignment: Equatable, Sendable {
    public static let top = VerticalAlignment(), center = VerticalAlignment(), bottom = VerticalAlignment(), firstTextBaseline = VerticalAlignment(), lastTextBaseline = VerticalAlignment()
    public init(_ id: any AlignmentID.Type) {}
    init() {}
}
public protocol AlignmentID { static func defaultValue(in context: ViewDimensions) -> CGFloat }
public struct Alignment: Equatable, Sendable {
    public var horizontal: HorizontalAlignment; public var vertical: VerticalAlignment
    public init(horizontal: HorizontalAlignment, vertical: VerticalAlignment) { self.horizontal = horizontal; self.vertical = vertical }
    public static let center = Alignment(horizontal: .center, vertical: .center), leading = Alignment(horizontal: .leading, vertical: .center), trailing = Alignment(horizontal: .trailing, vertical: .center), top = Alignment(horizontal: .center, vertical: .top), bottom = Alignment(horizontal: .center, vertical: .bottom), topLeading = Alignment(horizontal: .leading, vertical: .top), topTrailing = Alignment(horizontal: .trailing, vertical: .top), bottomLeading = Alignment(horizontal: .leading, vertical: .bottom), bottomTrailing = Alignment(horizontal: .trailing, vertical: .bottom), leadingFirstTextBaseline = Alignment(horizontal: .leading, vertical: .firstTextBaseline), centerFirstTextBaseline = Alignment(horizontal: .center, vertical: .firstTextBaseline), trailingFirstTextBaseline = Alignment(horizontal: .trailing, vertical: .firstTextBaseline)
}
public struct ViewDimensions {
    public var width: CGFloat { 0 }; public var height: CGFloat { 0 }
    public subscript(guide: HorizontalAlignment) -> CGFloat { 0 }
    public subscript(guide: VerticalAlignment) -> CGFloat { 0 }
    public subscript(explicit guide: HorizontalAlignment) -> CGFloat? { nil }
    public subscript(explicit guide: VerticalAlignment) -> CGFloat? { nil }
}
public enum ContentMode: Hashable, CaseIterable { case fit, fill }
public enum TextAlignment: Hashable, CaseIterable, Sendable { case leading, center, trailing }
public enum ColorScheme: CaseIterable, Hashable, Sendable { case light, dark }
public enum ColorSchemeContrast: CaseIterable, Hashable, Sendable { case standard, increased }
public enum UserInterfaceSizeClass: Hashable, Sendable { case compact, regular }
public enum ScenePhase: Comparable, Hashable, Sendable { case background, inactive, active }
public enum DynamicTypeSize: Hashable, Comparable, CaseIterable, Sendable {
    case xSmall, small, medium, large, xLarge, xxLarge, xxxLarge, accessibility1, accessibility2, accessibility3, accessibility4, accessibility5
    public var isAccessibilitySize: Bool { self >= .accessibility1 }
}
public enum ControlSize: CaseIterable, Hashable, Sendable { case mini, small, regular, large, extraLarge }
public enum Visibility: Hashable, CaseIterable, Sendable { case automatic, visible, hidden }
public enum Prominence: Hashable, Sendable { case standard, increased }
public enum LegibilityWeight: Hashable, Sendable { case regular, bold }
public struct ButtonRole: Equatable, Sendable { public static let destructive = ButtonRole(), cancel = ButtonRole(); public static let close = ButtonRole(), confirm = ButtonRole() }
public struct KeyEquivalent: ExpressibleByExtendedGraphemeClusterLiteral, Hashable, Sendable {
    public init(_ character: Character) {}
    public init(extendedGraphemeClusterLiteral: Character) {}
    public static let `return` = KeyEquivalent("\r"), escape = KeyEquivalent("e")
}
public struct EventModifiers: OptionSet, Hashable, Sendable { public let rawValue: Int; public init(rawValue: Int) { self.rawValue = rawValue }; public static let command = EventModifiers(rawValue: 1), shift = EventModifiers(rawValue: 2), option = EventModifiers(rawValue: 4), control = EventModifiers(rawValue: 8) }
@propertyWrapper public struct Namespace: DynamicProperty { public init() {}; public var wrappedValue: Namespace.ID { ID() }; public struct ID: Hashable, Sendable {} }
public protocol DynamicProperty {}

// MARK: Property wrappers
@propertyWrapper public struct State<Value>: DynamicProperty {
    public init(wrappedValue value: Value) {}
    public init(initialValue value: Value) {}
    public var wrappedValue: Value { get { fatalError() } nonmutating set {} }
    public var projectedValue: Binding<Value> { fatalError() }
}
extension State where Value: ExpressibleByNilLiteral { public init() {} }
@propertyWrapper @dynamicMemberLookup public struct Binding<Value> {
    public init(get: @escaping () -> Value, set: @escaping (Value) -> Void) {}
    public init(get: @escaping () -> Value, set: @escaping (Value, Transaction) -> Void) {}
    public init(projectedValue: Binding<Value>) {}
    public static func constant(_ value: Value) -> Binding<Value> { fatalError() }
    public var wrappedValue: Value { get { fatalError() } nonmutating set {} }
    public var projectedValue: Binding<Value> { self }
    public subscript<Subject>(dynamicMember keyPath: WritableKeyPath<Value, Subject>) -> Binding<Subject> { fatalError() }
    public func animation(_ animation: Animation? = .default) -> Binding<Value> { self }
}
extension Binding: Identifiable where Value: Identifiable { public var id: Value.ID { fatalError() } }
@propertyWrapper public struct Environment<Value>: DynamicProperty {
    public init(_ keyPath: KeyPath<EnvironmentValues, Value>) {}
    public var wrappedValue: Value { fatalError() }
}
extension Environment {
    public init(_ objectType: Value.Type) where Value: AnyObject & Observable {}
    public init<T>(_ objectType: T.Type) where Value == T?, T: AnyObject & Observable {}
}
@propertyWrapper public struct EnvironmentObject<ObjectType: ObservableObject>: DynamicProperty {
    public init() {}
    public var wrappedValue: ObjectType { fatalError() }
    @dynamicMemberLookup public struct Wrapper { public subscript<Subject>(dynamicMember keyPath: ReferenceWritableKeyPath<ObjectType, Subject>) -> Binding<Subject> { fatalError() } }
    public var projectedValue: Wrapper { fatalError() }
}
@propertyWrapper public struct ObservedObject<ObjectType: ObservableObject>: DynamicProperty {
    public init(wrappedValue: ObjectType) {}
    public init(initialValue: ObjectType) {}
    public var wrappedValue: ObjectType { fatalError() }
    @dynamicMemberLookup public struct Wrapper { public subscript<Subject>(dynamicMember keyPath: ReferenceWritableKeyPath<ObjectType, Subject>) -> Binding<Subject> { fatalError() } }
    public var projectedValue: Wrapper { fatalError() }
}
@propertyWrapper public struct StateObject<ObjectType: ObservableObject>: DynamicProperty {
    public init(wrappedValue thunk: @autoclosure @escaping () -> ObjectType) {}
    public var wrappedValue: ObjectType { fatalError() }
    public var projectedValue: ObservedObject<ObjectType>.Wrapper { fatalError() }
}
@propertyWrapper public struct Bindable<Value> {
    public init(wrappedValue: Value) where Value: AnyObject & Observable {}
    public var wrappedValue: Value { get { fatalError() } set {} }
}
@propertyWrapper public struct AppStorage<Value>: DynamicProperty {
    @available(*, unavailable) public init() { fatalError() }
    public var wrappedValue: Value { get { fatalError() } nonmutating set {} }
    public var projectedValue: Binding<Value> { fatalError() }
}
extension AppStorage {
    public init(wrappedValue: Value, _ key: String, store: UserDefaults? = nil) where Value == Bool {}
    public init(wrappedValue: Value, _ key: String, store: UserDefaults? = nil) where Value == Int {}
    public init(wrappedValue: Value, _ key: String, store: UserDefaults? = nil) where Value == Double {}
    public init(wrappedValue: Value, _ key: String, store: UserDefaults? = nil) where Value == String {}
    public init(wrappedValue: Value, _ key: String, store: UserDefaults? = nil) where Value: RawRepresentable, Value.RawValue == String {}
    public init(wrappedValue: Value, _ key: String, store: UserDefaults? = nil) where Value: RawRepresentable, Value.RawValue == Int {}
}
@propertyWrapper public struct ScaledMetric<Value: BinaryFloatingPoint>: DynamicProperty {
    public init(wrappedValue: Value) {}
    public init(wrappedValue: Value, relativeTo textStyle: Font.TextStyle) {}
    public var wrappedValue: Value { fatalError() }
}
@propertyWrapper public struct FocusState<Value: Hashable>: DynamicProperty {
    public init() where Value == Bool {}
    public var wrappedValue: Value { get { fatalError() } nonmutating set {} }
    public struct Binding {
        public var wrappedValue: Value { get { fatalError() } nonmutating set {} }
    }
    public var projectedValue: FocusState<Value>.Binding { fatalError() }
}
@propertyWrapper public struct UIApplicationDelegateAdaptor<DelegateType: NSObject & UIApplicationDelegate>: DynamicProperty {
    public init(_ delegateType: DelegateType.Type = DelegateType.self) {}
    public var wrappedValue: DelegateType { fatalError() }
}

// MARK: Environment
public struct EnvironmentValues {
    public init() {}
    public subscript<K: EnvironmentKey>(key: K.Type) -> K.Value { get { fatalError() } set {} }
    public var colorScheme: ColorScheme { get { .light } set {} }
    public var colorSchemeContrast: ColorSchemeContrast { .standard }
    public var displayScale: CGFloat { get { 2 } set {} }
    public var dynamicTypeSize: DynamicTypeSize { get { .large } set {} }
    public var horizontalSizeClass: UserInterfaceSizeClass? { get { nil } set {} }
    public var verticalSizeClass: UserInterfaceSizeClass? { get { nil } set {} }
    public var isEnabled: Bool { get { true } set {} }
    public var scenePhase: ScenePhase { get { .active } set {} }
    public var accessibilityReduceMotion: Bool { false }
    public var accessibilityReduceTransparency: Bool { false }
    public var accessibilityDifferentiateWithoutColor: Bool { false }
    public var accessibilityVoiceOverEnabled: Bool { false }
    public var legibilityWeight: LegibilityWeight? { nil }
    public var layoutDirection: LayoutDirection { get { .leftToRight } set {} }
    public var locale: Locale { get { .current } set {} }
    public var dismiss: DismissAction { DismissAction() }
    public var editMode: Binding<EditMode>? { get { nil } set {} }
    public var openURL: OpenURLAction { get { OpenURLAction() } set {} }
    @available(iOS 27.1, *) public var toolbarVerticalEdge: HorizontalEdge? { nil }
    // iOS 17.0+: whether the scene is being recorded, mirrored or shown over AirPlay.
    public var isSceneCaptured: Bool { get { false } set {} }
}
public enum LayoutDirection: Hashable, CaseIterable, Sendable { case leftToRight, rightToLeft }
public protocol EnvironmentKey { associatedtype Value; static var defaultValue: Value { get } }
public struct DismissAction { public func callAsFunction() {} }
public struct OpenURLAction {
    public init() {}
    public init(handler: @escaping (URL) -> Result) {}
    public func callAsFunction(_ url: URL) {}
    public func callAsFunction(_ url: URL, completion: @escaping (Bool) -> Void) {}
    public struct Result { public static let handled = Result(), discarded = Result(), systemAction = Result() }
}
public protocol PreferenceKey {
    associatedtype Value
    static var defaultValue: Value { get }
    static func reduce(value: inout Value, nextValue: () -> Value)
}
extension PreferenceKey where Value: ExpressibleByNilLiteral { public static var defaultValue: Value { nil } }
public struct Transaction {
    public init() {}
    public init(animation: Animation?) {}
    public var animation: Animation?
    public var disablesAnimations: Bool = false
}
public func withAnimation<Result>(_ animation: Animation? = .default, _ body: () throws -> Result) rethrows -> Result { try body() }
public func withAnimation<Result>(_ animation: Animation? = .default, completionCriteria: AnimationCompletionCriteria = .logicallyComplete, _ body: () throws -> Result, completion: @escaping () -> Void) rethrows -> Result { try body() }
public func withTransaction<Result>(_ transaction: Transaction, _ body: () throws -> Result) rethrows -> Result { try body() }
public struct AnimationCompletionCriteria: Hashable, Sendable { public static let logicallyComplete = AnimationCompletionCriteria(), removed = AnimationCompletionCriteria() }

// MARK: Animation
public struct Animation: Equatable, Sendable {
    public static let `default` = Animation()
    public static var linear: Animation { Animation() }
    public static var easeIn: Animation { Animation() }
    public static var easeOut: Animation { Animation() }
    public static var easeInOut: Animation { Animation() }
    public static var smooth: Animation { Animation() }
    public static var snappy: Animation { Animation() }
    public static var bouncy: Animation { Animation() }
    public static var spring: Animation { Animation() }
    public static func linear(duration: TimeInterval) -> Animation { Animation() }
    public static func easeIn(duration: TimeInterval) -> Animation { Animation() }
    public static func easeOut(duration: TimeInterval) -> Animation { Animation() }
    public static func easeInOut(duration: TimeInterval) -> Animation { Animation() }
    public static func smooth(duration: TimeInterval = 0.5, extraBounce: Double = 0.0) -> Animation { Animation() }
    public static func snappy(duration: TimeInterval = 0.5, extraBounce: Double = 0.0) -> Animation { Animation() }
    public static func bouncy(duration: TimeInterval = 0.5, extraBounce: Double = 0.0) -> Animation { Animation() }
    public static func spring(duration: TimeInterval = 0.5, bounce: Double = 0.0, blendDuration: Double = 0) -> Animation { Animation() }
    public static func spring(response: Double = 0.5, dampingFraction: Double = 0.825, blendDuration: TimeInterval = 0) -> Animation { Animation() }
    public static func timingCurve(_ p1x: Double, _ p1y: Double, _ p2x: Double, _ p2y: Double, duration: TimeInterval = 0.35) -> Animation { Animation() }
    public static func interactiveSpring() -> Animation { Animation() }
    public func delay(_ delay: TimeInterval) -> Animation { self }
    public func speed(_ speed: Double) -> Animation { self }
    public func repeatForever(autoreverses: Bool = true) -> Animation { self }
    public func repeatCount(_ repeatCount: Int, autoreverses: Bool = true) -> Animation { self }
}

// MARK: Transitions
public protocol Transition {}
public struct BlurReplaceTransition: Transition { public enum Configuration { case downUp, upUp } }
extension Transition where Self == BlurReplaceTransition {
    public static var blurReplace: BlurReplaceTransition { BlurReplaceTransition() }
    public static func blurReplace(_ config: BlurReplaceTransition.Configuration = .downUp) -> BlurReplaceTransition { BlurReplaceTransition() }
}
public struct AnyTransition {
    public init<T: Transition>(_ transition: T) {}
    public static let opacity = AnyTransition(), identity = AnyTransition(), slide = AnyTransition(), scale = AnyTransition()
    init() {}
    public static func move(edge: Edge) -> AnyTransition { AnyTransition() }
    public static func push(from edge: Edge) -> AnyTransition { AnyTransition() }
    public static func offset(x: CGFloat = 0, y: CGFloat = 0) -> AnyTransition { AnyTransition() }
    public static func scale(scale: CGFloat, anchor: UnitPoint = .center) -> AnyTransition { AnyTransition() }
    public static func asymmetric(insertion: AnyTransition, removal: AnyTransition) -> AnyTransition { AnyTransition() }
    public func combined(with other: AnyTransition) -> AnyTransition { self }
    public func animation(_ animation: Animation?) -> AnyTransition { self }
}
public struct ContentTransition: Equatable, Sendable {
    public static let identity = ContentTransition(), opacity = ContentTransition(), interpolate = ContentTransition()
    public static func numericText(countsDown: Bool = false) -> ContentTransition { ContentTransition() }
    public static func numericText(value: Double) -> ContentTransition { ContentTransition() }
    public static func symbolEffect<T: SymbolEffect & ContentTransitionSymbolEffect>(_ effect: T, options: SymbolEffectOptions = .default) -> ContentTransition { ContentTransition() }
    public static var symbolEffect: ContentTransition { ContentTransition() }
}

// MARK: Symbol effects
public protocol SymbolEffect {}
public protocol ContentTransitionSymbolEffect {}
public protocol DiscreteSymbolEffect {}
public protocol IndefiniteSymbolEffect {}
public struct SymbolEffectOptions: Sendable { public static let `default` = SymbolEffectOptions(); public static let nonRepeating = SymbolEffectOptions(); public static func `repeat`(_ count: Int) -> SymbolEffectOptions { SymbolEffectOptions() }; public func speed(_ s: Double) -> SymbolEffectOptions { self } }
public struct BounceSymbolEffect: SymbolEffect, DiscreteSymbolEffect { public var up: BounceSymbolEffect { self }; public var down: BounceSymbolEffect { self }; public var byLayer: BounceSymbolEffect { self }; public var wholeSymbol: BounceSymbolEffect { self } }
public struct ReplaceSymbolEffect: SymbolEffect, ContentTransitionSymbolEffect { public var downUp: ReplaceSymbolEffect { self }; public var offUp: ReplaceSymbolEffect { self }; public var upUp: ReplaceSymbolEffect { self }; public var byLayer: ReplaceSymbolEffect { self } }
public struct PulseSymbolEffect: SymbolEffect, IndefiniteSymbolEffect, DiscreteSymbolEffect {}
extension SymbolEffect where Self == BounceSymbolEffect { public static var bounce: BounceSymbolEffect { BounceSymbolEffect() } }
extension SymbolEffect where Self == ReplaceSymbolEffect { public static var replace: ReplaceSymbolEffect { ReplaceSymbolEffect() } }
extension SymbolEffect where Self == PulseSymbolEffect { public static var pulse: PulseSymbolEffect { PulseSymbolEffect() } }
public enum SymbolRenderingMode: Sendable { case monochrome, hierarchical, multicolor, palette }
extension View {
    public func symbolEffect<T: SymbolEffect & DiscreteSymbolEffect, U: Equatable>(_ effect: T, options: SymbolEffectOptions = .default, value: U) -> some View { _V() }
    public func symbolEffect<T: SymbolEffect & IndefiniteSymbolEffect>(_ effect: T, options: SymbolEffectOptions = .default, isActive: Bool = true) -> some View { _V() }
    public func symbolRenderingMode(_ mode: SymbolRenderingMode?) -> some View { _V() }
}

// MARK: Font
public struct Font: Hashable, Sendable {
    public enum TextStyle: CaseIterable, Hashable, Sendable { case largeTitle, title, title2, title3, headline, subheadline, body, callout, footnote, caption, caption2, extraLargeTitle, extraLargeTitle2 }
    public struct Weight: Hashable, Sendable { public static let ultraLight = Weight(), thin = Weight(), light = Weight(), regular = Weight(), medium = Weight(), semibold = Weight(), bold = Weight(), heavy = Weight(), black = Weight() }
    public enum Design: Hashable, Sendable { case `default`, serif, rounded, monospaced }
    public struct Width: Hashable, Sendable { public static let compressed = Width(), condensed = Width(), standard = Width(), expanded = Width() }
    public static let largeTitle = Font(), title = Font(), title2 = Font(), title3 = Font(), headline = Font(), subheadline = Font(), body = Font(), callout = Font(), footnote = Font(), caption = Font(), caption2 = Font()
    public static func system(_ style: TextStyle, design: Design? = nil, weight: Weight? = nil) -> Font { Font() }
    public static func system(size: CGFloat, weight: Weight? = nil, design: Design? = nil) -> Font { Font() }
    public static func custom(_ name: String, size: CGFloat, relativeTo textStyle: TextStyle) -> Font { Font() }
    public func weight(_ weight: Weight) -> Font { self }
    public func monospacedDigit() -> Font { self }
    public func monospaced() -> Font { self }
    public func bold() -> Font { self }
    public func italic() -> Font { self }
    public func smallCaps() -> Font { self }
    public func leading(_ leading: Leading) -> Font { self }
    public func width(_ width: Width) -> Font { self }
    public enum Leading: Hashable, Sendable { case standard, tight, loose }
}

// MARK: ShapeStyle & Color
public protocol ShapeStyle: Sendable {}
public struct AnyShapeStyle: ShapeStyle { public init<S: ShapeStyle>(_ style: S) {} }
public struct Color: Hashable, ShapeStyle, View, Sendable {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(uiColor: UIColor) {}
    public init(_ name: String, bundle: Bundle? = nil) {}
    public init(red: Double, green: Double, blue: Double, opacity: Double = 1) {}
    public init(white: Double, opacity: Double = 1) {}
    public init(hue: Double, saturation: Double, brightness: Double, opacity: Double = 1) {}
    public static let black = Color(white: 0), white = Color(white: 1), clear = Color(white: 0, opacity: 0), primary = Color(white: 0), secondary = Color(white: 0), accentColor = Color(white: 0), red = Color(white: 0), green = Color(white: 0), blue = Color(white: 0), orange = Color(white: 0), yellow = Color(white: 0), gray = Color(white: 0), teal = Color(white: 0), indigo = Color(white: 0), pink = Color(white: 0)
    public func opacity(_ opacity: Double) -> Color { self }
    public func mix(with rhs: Color, by fraction: Double) -> Color { self }
    public var gradient: AnyGradient { AnyGradient() }
}
public struct AnyGradient: ShapeStyle {}
public struct HierarchicalShapeStyle: ShapeStyle { public static let primary = HierarchicalShapeStyle(), secondary = HierarchicalShapeStyle(), tertiary = HierarchicalShapeStyle(), quaternary = HierarchicalShapeStyle() }
public struct TintShapeStyle: ShapeStyle {}
public struct ForegroundStyle: ShapeStyle { public init() {} }
public struct BackgroundStyle: ShapeStyle { public init() {} }
extension ShapeStyle where Self == HierarchicalShapeStyle {
    public static var primary: HierarchicalShapeStyle { .primary }
    public static var secondary: HierarchicalShapeStyle { .secondary }
    public static var tertiary: HierarchicalShapeStyle { .tertiary }
    public static var quaternary: HierarchicalShapeStyle { .quaternary }
}
extension ShapeStyle where Self == TintShapeStyle { public static var tint: TintShapeStyle { TintShapeStyle() } }
extension ShapeStyle where Self == BackgroundStyle { public static var background: BackgroundStyle { BackgroundStyle() } }
extension ShapeStyle where Self == ForegroundStyle { public static var foreground: ForegroundStyle { ForegroundStyle() } }
extension ShapeStyle where Self == Color {
    public static var black: Color { .black }
    public static var white: Color { .white }
    public static var clear: Color { .clear }
    public static var red: Color { .red }
    public static var accentColor: Color { .accentColor }
}
extension ShapeStyle {
    public func opacity(_ opacity: Double) -> some ShapeStyle { self }
}
public struct Material: ShapeStyle {
    public static let ultraThin = Material(), thin = Material(), regular = Material(), thick = Material(), ultraThick = Material(), bar = Material()
}
extension ShapeStyle where Self == Material {
    public static var ultraThinMaterial: Material { .ultraThin }
    public static var thinMaterial: Material { .thin }
    public static var regularMaterial: Material { .regular }
    public static var thickMaterial: Material { .thick }
    public static var ultraThickMaterial: Material { .ultraThick }
    public static var bar: Material { .bar }
}
public struct Gradient: Hashable, Sendable {
    public struct Stop: Hashable, Sendable { public var color: Color; public var location: CGFloat; public init(color: Color, location: CGFloat) { self.color = color; self.location = location } }
    public init(colors: [Color]) {}
    public init(stops: [Gradient.Stop]) {}
}
public struct LinearGradient: ShapeStyle, View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(gradient: Gradient, startPoint: UnitPoint, endPoint: UnitPoint) {}
    public init(colors: [Color], startPoint: UnitPoint, endPoint: UnitPoint) {}
    public init(stops: [Gradient.Stop], startPoint: UnitPoint, endPoint: UnitPoint) {}
}
public struct RadialGradient: ShapeStyle, View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(gradient: Gradient, center: UnitPoint, startRadius: CGFloat, endRadius: CGFloat) {}
    public init(colors: [Color], center: UnitPoint, startRadius: CGFloat, endRadius: CGFloat) {}
    public init(stops: [Gradient.Stop], center: UnitPoint, startRadius: CGFloat, endRadius: CGFloat) {}
}
extension ShapeStyle where Self == LinearGradient {
    public static func linearGradient(_ gradient: Gradient, startPoint: UnitPoint, endPoint: UnitPoint) -> LinearGradient { LinearGradient(gradient: gradient, startPoint: startPoint, endPoint: endPoint) }
    public static func linearGradient(colors: [Color], startPoint: UnitPoint, endPoint: UnitPoint) -> LinearGradient { LinearGradient(colors: colors, startPoint: startPoint, endPoint: endPoint) }
    public static func linearGradient(stops: [Gradient.Stop], startPoint: UnitPoint, endPoint: UnitPoint) -> LinearGradient { LinearGradient(stops: stops, startPoint: startPoint, endPoint: endPoint) }
}

// MARK: Shapes
public enum RoundedCornerStyle: Hashable, Sendable { case circular, continuous }
public struct FillStyle: Equatable, Sendable { public init(eoFill: Bool = false, antialiased: Bool = true) {} }
public struct StrokeStyle: Equatable, Sendable {
    public var lineWidth: CGFloat; public var lineCap: CGLineCap; public var lineJoin: CGLineJoin; public var miterLimit: CGFloat; public var dash: [CGFloat]; public var dashPhase: CGFloat
    public init(lineWidth: CGFloat = 1, lineCap: CGLineCap = .butt, lineJoin: CGLineJoin = .miter, miterLimit: CGFloat = 10, dash: [CGFloat] = [CGFloat](), dashPhase: CGFloat = 0) { self.lineWidth = lineWidth; self.lineCap = lineCap; self.lineJoin = lineJoin; self.miterLimit = miterLimit; self.dash = dash; self.dashPhase = dashPhase }
}
public enum CGLineCap: Int32, Sendable { case butt, round, square }
public enum CGLineJoin: Int32, Sendable { case miter, round, bevel }
public protocol Animatable { associatedtype AnimatableData: VectorArithmetic; var animatableData: AnimatableData { get set } }
public protocol VectorArithmetic: AdditiveArithmetic {}
extension Double: VectorArithmetic {}
extension CGFloat: VectorArithmetic {}
extension Float: VectorArithmetic {}
public struct EmptyAnimatableData: VectorArithmetic { public static var zero: Self { Self() }; public static func + (a: Self, b: Self) -> Self { a }; public static func - (a: Self, b: Self) -> Self { a } }
public struct AnimatablePair<First: VectorArithmetic, Second: VectorArithmetic>: VectorArithmetic {
    public var first: First; public var second: Second
    public init(_ first: First, _ second: Second) { self.first = first; self.second = second }
    public static var zero: Self { Self(.zero, .zero) }; public static func + (a: Self, b: Self) -> Self { a }; public static func - (a: Self, b: Self) -> Self { a }
}
extension Animatable where AnimatableData == EmptyAnimatableData { public var animatableData: EmptyAnimatableData { get { EmptyAnimatableData() } set {} } }
public protocol Shape: Animatable, View, Sendable { func path(in rect: CGRect) -> Path; nonisolated func sizeThatFits(_ proposal: ProposedViewSize) -> CGSize }
extension Shape { public nonisolated func sizeThatFits(_ proposal: ProposedViewSize) -> CGSize { .zero } }
extension Shape { public var body: _ShapeView<Self, ForegroundStyle> { fatalError() } }
extension Shape where AnimatableData == EmptyAnimatableData { }
public protocol InsettableShape: Shape { associatedtype InsetShape: InsettableShape; func inset(by amount: CGFloat) -> InsetShape }
public struct _ShapeView<S: Shape, St: ShapeStyle>: View { public typealias Body = Never; public var body: Never { fatalError() } }
public struct _StrokedShape<S: Shape>: Shape { public typealias AnimatableData = EmptyAnimatableData; public func path(in rect: CGRect) -> Path { Path() } }
public struct _TrimmedShape<S: Shape>: Shape { public typealias AnimatableData = EmptyAnimatableData; public func path(in rect: CGRect) -> Path { Path() } }
public struct _InsetShape<S: Shape>: InsettableShape { public typealias AnimatableData = EmptyAnimatableData; public func path(in rect: CGRect) -> Path { Path() }; public func inset(by amount: CGFloat) -> _InsetShape<S> { self } }
public struct _AnyShapeOp<S: Shape>: Shape { public typealias AnimatableData = EmptyAnimatableData; public func path(in rect: CGRect) -> Path { Path() } }
extension Shape {
    public func fill<S: ShapeStyle>(_ content: S = .foreground, style: FillStyle = FillStyle()) -> _ShapeView<Self, S> { fatalError() }
    public func stroke<S: ShapeStyle>(_ content: S, style: StrokeStyle, antialiased: Bool = true) -> some View { _V() }
    public func stroke<S: ShapeStyle>(_ content: S, lineWidth: CGFloat = 1, antialiased: Bool = true) -> some View { _V() }
    public func stroke(style: StrokeStyle) -> _StrokedShape<Self> { fatalError() }
    public func stroke(lineWidth: CGFloat = 1) -> _StrokedShape<Self> { fatalError() }
    public func trim(from startFraction: CGFloat = 0, to endFraction: CGFloat = 1) -> _TrimmedShape<Self> { fatalError() }
    public func rotation(_ angle: Angle, anchor: UnitPoint = .center) -> _AnyShapeOp<Self> { fatalError() }
    public func offset(x: CGFloat = 0, y: CGFloat = 0) -> _AnyShapeOp<Self> { fatalError() }
    public func scale(_ scale: CGFloat, anchor: UnitPoint = .center) -> _AnyShapeOp<Self> { fatalError() }
    public func scale(x: CGFloat = 1, y: CGFloat = 1, anchor: UnitPoint = .center) -> _AnyShapeOp<Self> { fatalError() }
}
extension InsettableShape {
    public func strokeBorder<S: ShapeStyle>(_ content: S, style: StrokeStyle, antialiased: Bool = true) -> some View { _V() }
    public func strokeBorder<S: ShapeStyle>(_ content: S = .foreground, lineWidth: CGFloat = 1, antialiased: Bool = true) -> some View { _V() }
    public func strokeBorder(style: StrokeStyle, antialiased: Bool = true) -> some View { _V() }
    public func strokeBorder(lineWidth: CGFloat = 1, antialiased: Bool = true) -> some View { _V() }
}
extension _ShapeView {
    public func stroke<S2: ShapeStyle>(_ content: S2, lineWidth: CGFloat = 1, antialiased: Bool = true) -> some View { _V() }
    public func stroke<S2: ShapeStyle>(_ content: S2, style: StrokeStyle, antialiased: Bool = true) -> some View { _V() }
}
extension _ShapeView where S: InsettableShape {
    public func strokeBorder<S2: ShapeStyle>(_ content: S2 = .foreground, lineWidth: CGFloat = 1, antialiased: Bool = true) -> some View { _V() }
    public func strokeBorder<S2: ShapeStyle>(_ content: S2, style: StrokeStyle, antialiased: Bool = true) -> some View { _V() }
}
public struct Circle: InsettableShape { public typealias AnimatableData = EmptyAnimatableData; public init() {}; public func path(in rect: CGRect) -> Path { Path() }; public func inset(by amount: CGFloat) -> _InsetShape<Circle> { fatalError() } }
public struct Capsule: InsettableShape { public typealias AnimatableData = EmptyAnimatableData; public init(style: RoundedCornerStyle = .continuous) {}; public func path(in rect: CGRect) -> Path { Path() }; public func inset(by amount: CGFloat) -> _InsetShape<Capsule> { fatalError() } }
public struct Rectangle: InsettableShape { public typealias AnimatableData = EmptyAnimatableData; public init() {}; public func path(in rect: CGRect) -> Path { Path() }; public func inset(by amount: CGFloat) -> _InsetShape<Rectangle> { fatalError() } }
public struct Ellipse: InsettableShape { public typealias AnimatableData = EmptyAnimatableData; public init() {}; public func path(in rect: CGRect) -> Path { Path() }; public func inset(by amount: CGFloat) -> _InsetShape<Ellipse> { fatalError() } }
public struct RoundedRectangle: InsettableShape {
    public typealias AnimatableData = EmptyAnimatableData
    public var cornerSize: CGSize; public var style: RoundedCornerStyle
    public init(cornerRadius: CGFloat, style: RoundedCornerStyle = .continuous) { cornerSize = .zero; self.style = style }
    public init(cornerSize: CGSize, style: RoundedCornerStyle = .continuous) { self.cornerSize = cornerSize; self.style = style }
    public func path(in rect: CGRect) -> Path { Path() }
    public func inset(by amount: CGFloat) -> _InsetShape<RoundedRectangle> { fatalError() }
}
public struct UnevenRoundedRectangle: InsettableShape {
    public typealias AnimatableData = EmptyAnimatableData
    public init(topLeadingRadius: CGFloat = 0, bottomLeadingRadius: CGFloat = 0, bottomTrailingRadius: CGFloat = 0, topTrailingRadius: CGFloat = 0, style: RoundedCornerStyle = .continuous) {}
    public func path(in rect: CGRect) -> Path { Path() }
    public func inset(by amount: CGFloat) -> _InsetShape<UnevenRoundedRectangle> { fatalError() }
}
public struct ContainerRelativeShape: InsettableShape { public typealias AnimatableData = EmptyAnimatableData; public init() {}; public func path(in rect: CGRect) -> Path { Path() }; public func inset(by amount: CGFloat) -> _InsetShape<ContainerRelativeShape> { fatalError() } }
public struct AnyShape: Shape { public typealias AnimatableData = EmptyAnimatableData; public init<S: Shape>(_ shape: S) {}; public func path(in rect: CGRect) -> Path { Path() } }
extension Shape where Self == Circle { public static var circle: Circle { Circle() } }
extension Shape where Self == Capsule { public static var capsule: Capsule { Capsule() } }
extension Shape where Self == Rectangle { public static var rect: Rectangle { Rectangle() } }
extension Shape where Self == RoundedRectangle { public static func rect(cornerRadius: CGFloat, style: RoundedCornerStyle = .continuous) -> RoundedRectangle { RoundedRectangle(cornerRadius: cornerRadius, style: style) } }
public struct Path: Shape, Equatable {
    public typealias AnimatableData = EmptyAnimatableData
    public init() {}
    public init(_ rect: CGRect) {}
    public init(roundedRect rect: CGRect, cornerRadius: CGFloat, style: RoundedCornerStyle = .continuous) {}
    public init(ellipseIn rect: CGRect) {}
    public init(_ callback: (inout Path) -> ()) {}
    public func path(in rect: CGRect) -> Path { self }
    public mutating func move(to end: CGPoint) {}
    public mutating func addLine(to end: CGPoint) {}
    public mutating func addLines(_ lines: [CGPoint]) {}
    public mutating func addQuadCurve(to end: CGPoint, control: CGPoint) {}
    public mutating func addCurve(to end: CGPoint, control1: CGPoint, control2: CGPoint) {}
    public mutating func addRect(_ rect: CGRect) {}
    public mutating func addRoundedRect(in rect: CGRect, cornerSize: CGSize, style: RoundedCornerStyle = .continuous) {}
    public mutating func addEllipse(in rect: CGRect) {}
    public mutating func addArc(center: CGPoint, radius: CGFloat, startAngle: Angle, endAngle: Angle, clockwise: Bool) {}
    public mutating func addPath(_ path: Path) {}
    public mutating func closeSubpath() {}
    public var isEmpty: Bool { true }
    public var boundingRect: CGRect { .zero }
    public var currentPoint: CGPoint? { nil }
}

// MARK: Text & Image
public protocol _FormatSpecifiable: Equatable {}
extension Int: _FormatSpecifiable {}
extension Int8: _FormatSpecifiable {}
extension Int16: _FormatSpecifiable {}
extension Int32: _FormatSpecifiable {}
extension Int64: _FormatSpecifiable {}
extension UInt: _FormatSpecifiable {}
extension UInt8: _FormatSpecifiable {}
extension UInt16: _FormatSpecifiable {}
extension UInt32: _FormatSpecifiable {}
extension UInt64: _FormatSpecifiable {}
extension Float: _FormatSpecifiable {}
extension Double: _FormatSpecifiable {}
extension CGFloat: _FormatSpecifiable {}
public struct LocalizedStringKey: Equatable, ExpressibleByStringInterpolation, Sendable {
    public init(_ value: String) {}
    public init(stringLiteral value: String) {}
    public struct StringInterpolation: StringInterpolationProtocol {
        public init(literalCapacity: Int, interpolationCount: Int) {}
        public mutating func appendLiteral(_ literal: String) {}
        public mutating func appendInterpolation(_ string: String) {}
        public mutating func appendInterpolation<T: _FormatSpecifiable>(_ value: T) {}
        public mutating func appendInterpolation<Subject: ReferenceConvertible>(_ subject: Subject, formatter: Formatter? = nil) {}
        public mutating func appendInterpolation<Subject: NSObject>(_ subject: Subject, formatter: Formatter? = nil) {}
        public mutating func appendInterpolation(_ image: Image) {}
        public mutating func appendInterpolation(_ attributedString: AttributedString) {}
        public mutating func appendInterpolation(_ date: Date, style: Text.DateStyle) {}
        public mutating func appendInterpolation(_ text: Text) {}
        public mutating func appendInterpolation<F: FormatStyle>(_ input: F.FormatInput, format: F) where F.FormatOutput == String {}
    }
    public init(stringInterpolation: StringInterpolation) {}
}
public struct Text: View, Equatable, Sendable {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(_ key: LocalizedStringKey, tableName: String? = nil, bundle: Bundle? = nil, comment: StaticString? = nil) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ content: S) {}
    public init(verbatim content: String) {}
    public init(_ attributed: AttributedString) {}
    public init<F: FormatStyle>(_ input: F.FormatInput, format: F) where F.FormatInput: Equatable, F.FormatOutput == String {}
    public init(_ date: Date, style: DateStyle) {}
    public init(timerInterval: ClosedRange<Date>, pauseTime: Date? = nil, countsDown: Bool = true, showsHours: Bool = true) {}
    public init(_ image: Image) {}
    public struct DateStyle: Sendable { public static let time = DateStyle(), date = DateStyle(), relative = DateStyle(), offset = DateStyle(), timer = DateStyle() }
    public enum Case: Hashable, Sendable { case uppercase, lowercase }
    public enum TruncationMode: Sendable { case head, tail, middle }
    public func font(_ font: Font?) -> Text { self }
    public func fontWeight(_ weight: Font.Weight?) -> Text { self }
    public func fontDesign(_ design: Font.Design?) -> Text { self }
    public func bold(_ isActive: Bool = true) -> Text { self }
    public func italic(_ isActive: Bool = true) -> Text { self }
    public func monospaced(_ isActive: Bool = true) -> Text { self }
    public func monospacedDigit() -> Text { self }
    public func foregroundStyle<S: ShapeStyle>(_ style: S) -> Text { self }
    public func foregroundColor(_ color: Color?) -> Text { self }
    public func kerning(_ kerning: CGFloat) -> Text { self }
    public func tracking(_ tracking: CGFloat) -> Text { self }
    public func baselineOffset(_ baselineOffset: CGFloat) -> Text { self }
    public func underline(_ isActive: Bool = true, color: Color? = nil) -> Text { self }
    public func strikethrough(_ isActive: Bool = true, color: Color? = nil) -> Text { self }
    public func textScale(_ scale: Text.Scale, isEnabled: Bool = true) -> Text { self }
    public struct Scale: Hashable, Sendable { public static let `default` = Scale(), secondary = Scale() }
    public func accessibilityLabel(_ label: Text) -> Text { self }
    public func accessibilityLabel<S: StringProtocol>(_ label: S) -> Text { self }
    public static func + (lhs: Text, rhs: Text) -> Text { lhs }
}
public struct Image: View, Equatable, Sendable {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(_ name: String, bundle: Bundle? = nil) {}
    public init(systemName: String) {}
    public init(decorative name: String, bundle: Bundle? = nil) {}
    public init(uiImage: UIImage) {}
    public enum Interpolation: Sendable { case none, low, medium, high }
    public enum ResizingMode: Sendable { case tile, stretch }
    public enum TemplateRenderingMode: Sendable { case template, original }
    public enum Scale: Hashable, Sendable { case small, medium, large }
    public func resizable(capInsets: EdgeInsets = EdgeInsets(), resizingMode: ResizingMode = .stretch) -> Image { self }
    public func interpolation(_ interpolation: Interpolation) -> Image { self }
    public func renderingMode(_ renderingMode: TemplateRenderingMode?) -> Image { self }
    public func antialiased(_ isAntialiased: Bool) -> Image { self }
    public func symbolRenderingMode(_ mode: SymbolRenderingMode?) -> Image { self }
}
public struct Label<Title: View, Icon: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(@ViewBuilder title: () -> Title, @ViewBuilder icon: () -> Icon) {}
}
extension Label where Title == Text, Icon == Image {
    public init(_ titleKey: LocalizedStringKey, systemImage name: String) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, systemImage name: String) {}
    public init(_ titleKey: LocalizedStringKey, image name: String) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, image name: String) {}
}
public protocol LabelStyle {}
public struct IconOnlyLabelStyle: LabelStyle {}
public struct TitleOnlyLabelStyle: LabelStyle {}
public struct TitleAndIconLabelStyle: LabelStyle {}
extension LabelStyle where Self == IconOnlyLabelStyle { public static var iconOnly: IconOnlyLabelStyle { IconOnlyLabelStyle() } }
extension LabelStyle where Self == TitleOnlyLabelStyle { public static var titleOnly: TitleOnlyLabelStyle { TitleOnlyLabelStyle() } }
extension LabelStyle where Self == TitleAndIconLabelStyle { public static var titleAndIcon: TitleAndIconLabelStyle { TitleAndIconLabelStyle() } }

// MARK: Stacks & containers
public struct VStack<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(alignment: HorizontalAlignment = .center, spacing: CGFloat? = nil, @ViewBuilder content: () -> Content) {} }
public struct HStack<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(alignment: VerticalAlignment = .center, spacing: CGFloat? = nil, @ViewBuilder content: () -> Content) {} }
public struct ZStack<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(alignment: Alignment = .center, @ViewBuilder content: () -> Content) {} }
public struct LazyVStack<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(alignment: HorizontalAlignment = .center, spacing: CGFloat? = nil, pinnedViews: PinnedScrollableViews = .init(), @ViewBuilder content: () -> Content) {} }
public struct LazyHStack<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(alignment: VerticalAlignment = .center, spacing: CGFloat? = nil, pinnedViews: PinnedScrollableViews = .init(), @ViewBuilder content: () -> Content) {} }
public struct PinnedScrollableViews: OptionSet, Sendable { public let rawValue: UInt32; public init(rawValue: UInt32) { self.rawValue = rawValue }; public init() { rawValue = 0 } }
public struct GridItem: Sendable {
    public enum Size: Sendable { case fixed(CGFloat), flexible(minimum: CGFloat = 10, maximum: CGFloat = .infinity), adaptive(minimum: CGFloat, maximum: CGFloat = .infinity) }
    public init(_ size: GridItem.Size = .flexible(), spacing: CGFloat? = nil, alignment: Alignment? = nil) {}
}
public struct LazyVGrid<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(columns: [GridItem], alignment: HorizontalAlignment = .center, spacing: CGFloat? = nil, pinnedViews: PinnedScrollableViews = .init(), @ViewBuilder content: () -> Content) {} }
public struct Grid<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(alignment: Alignment = .center, horizontalSpacing: CGFloat? = nil, verticalSpacing: CGFloat? = nil, @ViewBuilder content: () -> Content) {} }
public struct GridRow<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(alignment: VerticalAlignment? = nil, @ViewBuilder content: () -> Content) {} }
public struct Group<Content> { public init(@ViewBuilder content: () -> Content) where Content: View {} }
extension Group: View where Content: View { public typealias Body = Never; public var body: Never { fatalError() } }
public struct Spacer: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(minLength: CGFloat? = nil) {} }
public struct Divider: View { public typealias Body = Never; public var body: Never { fatalError() }; public init() {} }
public struct ForEach<Data: RandomAccessCollection, ID: Hashable, Content> { public init(_unsafe: ()) {} }
extension ForEach: View where Content: View { public typealias Body = Never; public var body: Never { fatalError() } }
extension ForEach where Content: View {
    public init(_ data: Data, @ViewBuilder content: @escaping (Data.Element) -> Content) where ID == Data.Element.ID, Data.Element: Identifiable {}
    public init(_ data: Data, id: KeyPath<Data.Element, ID>, @ViewBuilder content: @escaping (Data.Element) -> Content) {}
}
extension ForEach where Data == Range<Int>, ID == Int, Content: View {
    public init(_ data: Range<Int>, @ViewBuilder content: @escaping (Int) -> Content) {}
}
public struct ScrollView<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(_ axes: Axis.Set = .vertical, showsIndicators: Bool = true, @ViewBuilder content: () -> Content) {} }
public struct ScrollViewProxy { public func scrollTo<ID: Hashable>(_ id: ID, anchor: UnitPoint? = nil) {} }
public struct ScrollViewReader<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(@ViewBuilder content: @escaping (ScrollViewProxy) -> Content) {} }
public struct GeometryProxy {
    public var size: CGSize { .zero }
    public var safeAreaInsets: EdgeInsets { EdgeInsets() }
    public func frame(in coordinateSpace: some CoordinateSpaceProtocol) -> CGRect { .zero }
    public func frame(in coordinateSpace: CoordinateSpace) -> CGRect { .zero }
    public subscript<T>(anchor: Anchor<T>) -> T { fatalError() }
}
public enum CoordinateSpace: Hashable { case global, local, named(AnyHashable) }
public protocol CoordinateSpaceProtocol {}
public struct NamedCoordinateSpace: CoordinateSpaceProtocol {}
public struct GlobalCoordinateSpace: CoordinateSpaceProtocol {}
public struct LocalCoordinateSpace: CoordinateSpaceProtocol {}
extension CoordinateSpaceProtocol where Self == NamedCoordinateSpace {
    public static func named(_ name: some Hashable) -> NamedCoordinateSpace { NamedCoordinateSpace() }
    public static var scrollView: NamedCoordinateSpace { NamedCoordinateSpace() }
    public static func scrollView(axis: Axis) -> NamedCoordinateSpace { NamedCoordinateSpace() }
}
extension CoordinateSpaceProtocol where Self == GlobalCoordinateSpace { public static var global: GlobalCoordinateSpace { GlobalCoordinateSpace() } }
extension CoordinateSpaceProtocol where Self == LocalCoordinateSpace { public static var local: LocalCoordinateSpace { LocalCoordinateSpace() } }
public struct GeometryReader<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(@ViewBuilder content: @escaping (GeometryProxy) -> Content) {} }
public struct ViewThatFits<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(in axes: Axis.Set = [.horizontal, .vertical], @ViewBuilder content: () -> Content) {} }
public protocol TimelineSchedule {}
public struct PeriodicTimelineSchedule: TimelineSchedule {}
public struct EveryMinuteTimelineSchedule: TimelineSchedule {}
public struct AnimationTimelineSchedule: TimelineSchedule {}
extension TimelineSchedule where Self == PeriodicTimelineSchedule { public static func periodic(from startDate: Date, by interval: TimeInterval) -> PeriodicTimelineSchedule { PeriodicTimelineSchedule() } }
extension TimelineSchedule where Self == EveryMinuteTimelineSchedule { public static var everyMinute: EveryMinuteTimelineSchedule { EveryMinuteTimelineSchedule() } }
extension TimelineSchedule where Self == AnimationTimelineSchedule { public static var animation: AnimationTimelineSchedule { AnimationTimelineSchedule() }; public static func animation(minimumInterval: Double? = nil, paused: Bool = false) -> AnimationTimelineSchedule { AnimationTimelineSchedule() } }
public struct TimelineViewDefaultContext { public var date: Date { Date() } }
public struct TimelineView<Schedule: TimelineSchedule, Content> {}
extension TimelineView: View where Content: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public typealias Context = TimelineViewDefaultContext
    public init(_ schedule: Schedule, @ViewBuilder content: @escaping (TimelineViewDefaultContext) -> Content) {}
}
public struct PhaseAnimator<Phase: Equatable, Content: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(_ phases: some Sequence<Phase>, @ViewBuilder content: @escaping (Phase) -> Content, animation: @escaping (Phase) -> Animation? = { _ in .default }) {}
    public init(_ phases: some Sequence<Phase>, trigger: some Equatable, @ViewBuilder content: @escaping (Phase) -> Content, animation: @escaping (Phase) -> Animation? = { _ in .default }) {}
}

// MARK: Layout protocol
public struct ProposedViewSize: Equatable, Sendable {
    public var width: CGFloat?; public var height: CGFloat?
    public init(width: CGFloat?, height: CGFloat?) { self.width = width; self.height = height }
    public init(_ size: CGSize) { width = size.width; height = size.height }
    public static let zero = ProposedViewSize(width: 0, height: 0), unspecified = ProposedViewSize(width: nil, height: nil), infinity = ProposedViewSize(width: .infinity, height: .infinity)
    public func replacingUnspecifiedDimensions(by size: CGSize = CGSize(width: 10, height: 10)) -> CGSize { .zero }
}
public struct ViewSpacing: Sendable { public init() {}; public func distance(to next: ViewSpacing, along axis: Axis) -> CGFloat { 0 } }
public struct LayoutSubview: Equatable {
    public func sizeThatFits(_ proposal: ProposedViewSize) -> CGSize { .zero }
    public func dimensions(in proposal: ProposedViewSize) -> ViewDimensions { ViewDimensions() }
    public func place(at position: CGPoint, anchor: UnitPoint = .topLeading, proposal: ProposedViewSize) {}
    public var spacing: ViewSpacing { ViewSpacing() }
    public var priority: Double { 0 }
    public subscript<K: LayoutValueKey>(key: K.Type) -> K.Value { fatalError() }
}
public protocol LayoutValueKey { associatedtype Value; static var defaultValue: Value { get } }
public struct LayoutSubviews: Equatable, RandomAccessCollection {
    public var startIndex: Int { 0 }; public var endIndex: Int { 0 }
    public subscript(index: Int) -> LayoutSubview { fatalError() }
    public subscript(bounds: Range<Int>) -> LayoutSubviews { self }
}
public protocol Layout: Animatable {
    typealias Subviews = LayoutSubviews
    associatedtype Cache = Void
    func makeCache(subviews: Self.Subviews) -> Self.Cache
    func sizeThatFits(proposal: ProposedViewSize, subviews: Self.Subviews, cache: inout Self.Cache) -> CGSize
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Self.Subviews, cache: inout Self.Cache)
    func spacing(subviews: Self.Subviews, cache: inout Self.Cache) -> ViewSpacing
}
extension Layout where Cache == () { public func makeCache(subviews: Self.Subviews) -> Cache { () } }
extension Layout { public func spacing(subviews: Self.Subviews, cache: inout Self.Cache) -> ViewSpacing { ViewSpacing() } }
extension Layout where AnimatableData == EmptyAnimatableData { }
extension Layout {
    public func callAsFunction<V: View>(@ViewBuilder _ content: () -> V) -> some View { _V() }
}
public struct AnyLayout: Layout {
    public typealias AnimatableData = EmptyAnimatableData
    public init<L: Layout>(_ layout: L) {}
    public func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize { .zero }
    public func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {}
}
public struct HStackLayout: Layout {
    public typealias AnimatableData = EmptyAnimatableData
    public init(alignment: VerticalAlignment = .center, spacing: CGFloat? = nil) {}
    public func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize { .zero }
    public func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {}
}
public struct VStackLayout: Layout {
    public typealias AnimatableData = EmptyAnimatableData
    public init(alignment: HorizontalAlignment = .center, spacing: CGFloat? = nil) {}
    public func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize { .zero }
    public func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {}
}
public struct ZStackLayout: Layout {
    public typealias AnimatableData = EmptyAnimatableData
    public init(alignment: Alignment = .center) {}
    public func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize { .zero }
    public func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {}
}

// MARK: Controls
public struct Button<Label: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(action: @escaping () -> Void, @ViewBuilder label: () -> Label) {}
    public init(role: ButtonRole?, action: @escaping () -> Void, @ViewBuilder label: () -> Label) {}
}
extension Button where Label == Text {
    public init(_ titleKey: LocalizedStringKey, action: @escaping () -> Void) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, action: @escaping () -> Void) {}
    public init(_ titleKey: LocalizedStringKey, role: ButtonRole?, action: @escaping () -> Void) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, role: ButtonRole?, action: @escaping () -> Void) {}
}
extension Button where Label == SwiftUI.Label<Text, Image> {
    public init(_ titleKey: LocalizedStringKey, systemImage: String, action: @escaping () -> Void) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, systemImage: String, action: @escaping () -> Void) {}
    public init(_ titleKey: LocalizedStringKey, systemImage: String, role: ButtonRole?, action: @escaping () -> Void) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, systemImage: String, role: ButtonRole?, action: @escaping () -> Void) {}
}
public struct Toggle<Label: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(isOn: Binding<Bool>, @ViewBuilder label: () -> Label) {}
}
extension Toggle where Label == Text {
    public init(_ titleKey: LocalizedStringKey, isOn: Binding<Bool>) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, isOn: Binding<Bool>) {}
}
public protocol ToggleStyle {}
public struct SwitchToggleStyle: ToggleStyle { public init(tint: Color? = nil) {} }
public struct DefaultToggleStyle: ToggleStyle {}
extension ToggleStyle where Self == SwitchToggleStyle { public static var `switch`: SwitchToggleStyle { SwitchToggleStyle() } }
extension ToggleStyle where Self == DefaultToggleStyle { public static var automatic: DefaultToggleStyle { DefaultToggleStyle() } }
public struct Link<Label: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(destination: URL, @ViewBuilder label: () -> Label) {} }
extension Link where Label == Text { public init(_ titleKey: LocalizedStringKey, destination: URL) {}; @_disfavoredOverload public init<S: StringProtocol>(_ title: S, destination: URL) {} }
public struct ProgressView<Label: View, CurrentValueLabel: View>: View { public typealias Body = Never; public var body: Never { fatalError() } }
extension ProgressView where Label == EmptyView, CurrentValueLabel == EmptyView { public init() {}; public init<V: BinaryFloatingPoint>(value: V?, total: V = 1.0) {} }
public struct Section<Parent, Content, Footer> {}
extension Section: View where Parent: View, Content: View, Footer: View { public typealias Body = Never; public var body: Never { fatalError() } }
extension Section where Parent: View, Content: View, Footer: View {
    public init(@ViewBuilder content: () -> Content, @ViewBuilder header: () -> Parent, @ViewBuilder footer: () -> Footer) {}
}
extension Section where Parent == EmptyView, Content: View, Footer == EmptyView { public init(@ViewBuilder content: () -> Content) {} }
extension Section where Parent: View, Content: View, Footer == EmptyView { public init(@ViewBuilder content: () -> Content, @ViewBuilder header: () -> Parent) {} }
extension Section where Parent == EmptyView, Content: View, Footer: View { public init(@ViewBuilder content: () -> Content, @ViewBuilder footer: () -> Footer) {} }
extension Section where Parent == Text, Content: View, Footer == EmptyView {
    public init(_ titleKey: LocalizedStringKey, @ViewBuilder content: () -> Content) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, @ViewBuilder content: () -> Content) {}
}
public struct List<SelectionValue: Hashable, Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() } }
extension List where SelectionValue == Never { public init(@ViewBuilder content: () -> Content) {} }
extension List { public init(selection: Binding<Set<SelectionValue>>?, @ViewBuilder content: () -> Content) {} }
public struct Form<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(@ViewBuilder content: () -> Content) {} }
public struct TextField<Label: View>: View { public typealias Body = Never; public var body: Never { fatalError() } }
extension TextField where Label == Text {
    public init(_ titleKey: LocalizedStringKey, text: Binding<String>) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, text: Binding<String>) {}
}
public struct EditButton: View { public typealias Body = Never; public var body: Never { fatalError() }; public init() {} }
public enum EditMode: Hashable, Sendable { case inactive, transient, active; public var isEditing: Bool { self != .inactive } }
public protocol ListStyle {}
public struct InsetGroupedListStyle: ListStyle { public init() {} }
public struct PlainListStyle: ListStyle { public init() {} }
extension ListStyle where Self == InsetGroupedListStyle { public static var insetGrouped: InsetGroupedListStyle { InsetGroupedListStyle() } }
extension ListStyle where Self == PlainListStyle { public static var plain: PlainListStyle { PlainListStyle() } }
public struct TextInputAutocapitalization: Sendable { public static let never = TextInputAutocapitalization(), words = TextInputAutocapitalization(), sentences = TextInputAutocapitalization(), characters = TextInputAutocapitalization() }
public struct SubmitLabel: Sendable { public static let done = SubmitLabel(), go = SubmitLabel(), send = SubmitLabel(), join = SubmitLabel(), route = SubmitLabel(), search = SubmitLabel(), `return` = SubmitLabel(), next = SubmitLabel(), `continue` = SubmitLabel() }
public struct SubmitTriggers: OptionSet, Sendable { public let rawValue: Int; public init(rawValue: Int) { self.rawValue = rawValue }; public static let text = SubmitTriggers(rawValue: 1), search = SubmitTriggers(rawValue: 2) }
extension View {
    public func listStyle<S: ListStyle>(_ style: S) -> some View { _V() }
    public func swipeActions<T: View>(edge: HorizontalEdge = .trailing, allowsFullSwipe: Bool = true, @ViewBuilder content: () -> T) -> some View { _V() }
    public func textInputAutocapitalization(_ autocapitalization: TextInputAutocapitalization?) -> some View { _V() }
    public func autocorrectionDisabled(_ disable: Bool = true) -> some View { _V() }
    public func submitLabel(_ submitLabel: SubmitLabel) -> some View { _V() }
    public func onSubmit(of triggers: SubmitTriggers = .text, _ action: @escaping () -> Void) -> some View { _V() }
    public func focused(_ condition: FocusState<Bool>.Binding) -> some View { _V() }
    public func keyboardType(_ type: UIKeyboardType) -> some View { _V() }
    public func textContentType(_ textContentType: UITextContentType?) -> some View { _V() }
}

// MARK: Button styles
public struct ButtonStyleConfiguration {
    public struct Label: View { public typealias Body = Never; public var body: Never { fatalError() } }
    public let role: ButtonRole?
    public let label: ButtonStyleConfiguration.Label
    public let isPressed: Bool
}
public struct PrimitiveButtonStyleConfiguration {
    public struct Label: View { public typealias Body = Never; public var body: Never { fatalError() } }
    public let role: ButtonRole?
    public let label: PrimitiveButtonStyleConfiguration.Label
    public func trigger() {}
}
public protocol ButtonStyle {
    associatedtype Body: View
    @ViewBuilder @MainActor func makeBody(configuration: Self.Configuration) -> Self.Body
    typealias Configuration = ButtonStyleConfiguration
}
public protocol PrimitiveButtonStyle {
    associatedtype Body: View
    @ViewBuilder @MainActor func makeBody(configuration: Self.Configuration) -> Self.Body
    typealias Configuration = PrimitiveButtonStyleConfiguration
}
public struct PlainButtonStyle: PrimitiveButtonStyle { public init() {}; public func makeBody(configuration: Configuration) -> some View { _V() } }
public struct BorderlessButtonStyle: PrimitiveButtonStyle { public init() {}; public func makeBody(configuration: Configuration) -> some View { _V() } }
public struct BorderedButtonStyle: PrimitiveButtonStyle { public init() {}; public func makeBody(configuration: Configuration) -> some View { _V() } }
public struct BorderedProminentButtonStyle: PrimitiveButtonStyle { public init() {}; public func makeBody(configuration: Configuration) -> some View { _V() } }
public struct DefaultButtonStyle: PrimitiveButtonStyle { public init() {}; public func makeBody(configuration: Configuration) -> some View { _V() } }
@available(iOS 26.0, *) public struct GlassButtonStyle: PrimitiveButtonStyle { public init() {}; public func makeBody(configuration: Configuration) -> some View { _V() } }
@available(iOS 26.0, *) public struct GlassProminentButtonStyle: PrimitiveButtonStyle { public init() {}; public func makeBody(configuration: Configuration) -> some View { _V() } }
extension PrimitiveButtonStyle where Self == PlainButtonStyle { public static var plain: PlainButtonStyle { PlainButtonStyle() } }
extension PrimitiveButtonStyle where Self == BorderlessButtonStyle { public static var borderless: BorderlessButtonStyle { BorderlessButtonStyle() } }
extension PrimitiveButtonStyle where Self == BorderedButtonStyle { public static var bordered: BorderedButtonStyle { BorderedButtonStyle() } }
extension PrimitiveButtonStyle where Self == BorderedProminentButtonStyle { public static var borderedProminent: BorderedProminentButtonStyle { BorderedProminentButtonStyle() } }
extension PrimitiveButtonStyle where Self == DefaultButtonStyle { public static var automatic: DefaultButtonStyle { DefaultButtonStyle() } }
@available(iOS 26.0, *) extension PrimitiveButtonStyle where Self == GlassButtonStyle { public static var glass: GlassButtonStyle { GlassButtonStyle() } }
@available(iOS 26.0, *) extension PrimitiveButtonStyle where Self == GlassProminentButtonStyle { public static var glassProminent: GlassProminentButtonStyle { GlassProminentButtonStyle() } }
public enum ButtonBorderShape: Sendable { case automatic, capsule, circle, roundedRectangle; public static func roundedRectangle(radius: CGFloat) -> ButtonBorderShape { .roundedRectangle } }

// MARK: Navigation
public struct NavigationPath: Equatable {
    public init() {}
    public var count: Int { 0 }
    public var isEmpty: Bool { true }
    public mutating func append<V: Hashable>(_ value: V) {}
    public mutating func removeLast(_ k: Int = 1) {}
}
public struct NavigationStack<Data, Root: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
}
extension NavigationStack where Data == NavigationPath {
    public init(@ViewBuilder root: () -> Root) {}
    public init(path: Binding<NavigationPath>, @ViewBuilder root: () -> Root) {}
}
public struct NavigationLink<Label: View, Destination: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(@ViewBuilder destination: () -> Destination, @ViewBuilder label: () -> Label) {}
}
extension NavigationLink where Destination == Never {
    public init<P: Hashable>(value: P?, @ViewBuilder label: () -> Label) {}
}
extension NavigationLink where Destination == Never, Label == Text {
    public init<P: Hashable>(_ titleKey: LocalizedStringKey, value: P?) {}
    @_disfavoredOverload public init<S: StringProtocol, P: Hashable>(_ title: S, value: P?) {}
}
public enum NavigationBarItem { public enum TitleDisplayMode: Sendable { case automatic, inline, large } }
public struct ToolbarTitleDisplayMode: Sendable { public static var automatic: ToolbarTitleDisplayMode { ToolbarTitleDisplayMode() }; public static var large: ToolbarTitleDisplayMode { ToolbarTitleDisplayMode() }; public static var inlineLarge: ToolbarTitleDisplayMode { ToolbarTitleDisplayMode() }; public static var inline: ToolbarTitleDisplayMode { ToolbarTitleDisplayMode() } }
public struct ToolbarItemPlacement: Sendable { public static let automatic = ToolbarItemPlacement(), topBarLeading = ToolbarItemPlacement(), topBarTrailing = ToolbarItemPlacement(), primaryAction = ToolbarItemPlacement(), cancellationAction = ToolbarItemPlacement(), confirmationAction = ToolbarItemPlacement(), principal = ToolbarItemPlacement(), bottomBar = ToolbarItemPlacement(), navigationBarLeading = ToolbarItemPlacement(), navigationBarTrailing = ToolbarItemPlacement(), status = ToolbarItemPlacement(), destructiveAction = ToolbarItemPlacement() }
public protocol ToolbarContent {}
public struct ToolbarItem<ID, Content: View>: ToolbarContent { public init(placement: ToolbarItemPlacement = .automatic, @ViewBuilder content: () -> Content) where ID == () {} }
public struct ToolbarItemGroup<Content: View>: ToolbarContent { public init(placement: ToolbarItemPlacement = .automatic, @ViewBuilder content: () -> Content) {} }
@resultBuilder public struct ToolbarContentBuilder {
    public static func buildBlock<each C: ToolbarContent>(_ content: repeat each C) -> _ToolbarTuple { _ToolbarTuple() }
    public static func buildIf<C: ToolbarContent>(_ c: C?) -> _ToolbarTuple { _ToolbarTuple() }
    public static func buildEither<C: ToolbarContent>(first: C) -> _ToolbarTuple { _ToolbarTuple() }
    public static func buildEither<C: ToolbarContent>(second: C) -> _ToolbarTuple { _ToolbarTuple() }
    public static func buildExpression<C: ToolbarContent>(_ c: C) -> C { c }
    public static func buildLimitedAvailability<C: ToolbarContent>(_ c: C) -> _ToolbarTuple { _ToolbarTuple() }
}
public struct _ToolbarTuple: ToolbarContent {}
public struct ToolbarPlacement: Sendable { public static let navigationBar = ToolbarPlacement(), tabBar = ToolbarPlacement(), bottomBar = ToolbarPlacement(), automatic = ToolbarPlacement() }
@available(iOS 26.0, *) public struct TabBarMinimizeBehavior: Sendable { public static let automatic = TabBarMinimizeBehavior(), onScrollDown = TabBarMinimizeBehavior(), onScrollUp = TabBarMinimizeBehavior(), never = TabBarMinimizeBehavior() }
@available(iOS 26.0, *) public struct ScrollEdgeEffectStyle: Sendable { public static let automatic = ScrollEdgeEffectStyle(), hard = ScrollEdgeEffectStyle(), soft = ScrollEdgeEffectStyle() }
public struct TabView<SelectionValue: Hashable, Content: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(selection: Binding<SelectionValue>?, @ViewBuilder content: () -> Content) {}
}
extension TabView where SelectionValue == Int { public init(@ViewBuilder content: () -> Content) {} }

// MARK: Glass (iOS 26)
@available(iOS 26.0, *) public struct Glass: Equatable, Sendable {
    public static var regular: Glass { Glass() }
    public static var clear: Glass { Glass() }
    public static var identity: Glass { Glass() }
    public func tint(_ color: Color?) -> Glass { self }
    public func interactive(_ isEnabled: Bool = true) -> Glass { self }
}
@available(iOS 26.0, *) public struct DefaultGlassEffectShape: Shape { public typealias AnimatableData = EmptyAnimatableData; public init() {}; public func path(in rect: CGRect) -> Path { Path() } }
@available(iOS 26.0, *) public struct GlassEffectContainer<Content: View>: View { public typealias Body = Never; public var body: Never { fatalError() }; public init(spacing: CGFloat? = nil, @ViewBuilder content: () -> Content) {} }
@available(iOS 26.0, *) public struct GlassEffectTransition: Sendable { public static let matchedGeometry = GlassEffectTransition(), materialize = GlassEffectTransition(), identity = GlassEffectTransition() }

// MARK: Accessibility
public struct AccessibilityTraits: SetAlgebra, Sendable {
    public init() {}
    public static let isButton = AccessibilityTraits(), isHeader = AccessibilityTraits(), isSelected = AccessibilityTraits(), isLink = AccessibilityTraits(), isImage = AccessibilityTraits(), isStaticText = AccessibilityTraits(), updatesFrequently = AccessibilityTraits(), isToggle = AccessibilityTraits(), isSummaryElement = AccessibilityTraits(), playsSound = AccessibilityTraits(), startsMediaSession = AccessibilityTraits(), isModal = AccessibilityTraits(), allowsDirectInteraction = AccessibilityTraits(), causesPageTurn = AccessibilityTraits(), isKeyboardKey = AccessibilityTraits(), isSearchField = AccessibilityTraits()
    public func union(_ other: Self) -> Self { self }
    public func intersection(_ other: Self) -> Self { self }
    public func symmetricDifference(_ other: Self) -> Self { self }
    public func contains(_ member: Self) -> Bool { true }
    public mutating func insert(_ newMember: Self) -> (inserted: Bool, memberAfterInsert: Self) { (true, self) }
    public mutating func remove(_ member: Self) -> Self? { nil }
    public mutating func update(with newMember: Self) -> Self? { nil }
    public mutating func formUnion(_ other: Self) {}
    public mutating func formIntersection(_ other: Self) {}
    public mutating func formSymmetricDifference(_ other: Self) {}
    public static func == (a: Self, b: Self) -> Bool { true }
}
public struct AccessibilityChildBehavior: Hashable, Sendable { public static let ignore = AccessibilityChildBehavior(), contain = AccessibilityChildBehavior(), combine = AccessibilityChildBehavior() }
public enum AccessibilityHeadingLevel: UInt { case unspecified, h1, h2, h3, h4, h5, h6 }
public enum AccessibilityAdjustmentDirection { case increment, decrement }
public struct AccessibilityActionKind: Equatable { public static let `default` = AccessibilityActionKind(), escape = AccessibilityActionKind(), magicTap = AccessibilityActionKind() ; public init(named name: Text) {}; init() {} }

// MARK: Feedback
public struct SensoryFeedback: Equatable, Sendable {
    public static let success = SensoryFeedback(), warning = SensoryFeedback(), error = SensoryFeedback(), selection = SensoryFeedback(), increase = SensoryFeedback(), decrease = SensoryFeedback(), start = SensoryFeedback(), stop = SensoryFeedback(), alignment = SensoryFeedback(), levelChange = SensoryFeedback(), pathComplete = SensoryFeedback()
    public static var impact: SensoryFeedback { SensoryFeedback() }
    public static func impact(weight: Weight = .medium, intensity: Double = 1.0) -> SensoryFeedback { SensoryFeedback() }
    public static func impact(flexibility: Flexibility, intensity: Double = 1.0) -> SensoryFeedback { SensoryFeedback() }
    public struct Weight: Equatable, Sendable { public static let light = Weight(), medium = Weight(), heavy = Weight() }
    public struct Flexibility: Equatable, Sendable { public static let rigid = Flexibility(), solid = Flexibility(), soft = Flexibility() }
}

// MARK: Visual effects
public protocol VisualEffect: Sendable {}
public struct EmptyVisualEffect: VisualEffect { public init() {} }
extension VisualEffect {
    public func opacity(_ opacity: Double) -> some VisualEffect { EmptyVisualEffect() }
    public func scaleEffect(_ scale: CGFloat, anchor: UnitPoint = .center) -> some VisualEffect { EmptyVisualEffect() }
    public func scaleEffect(_ scale: CGSize, anchor: UnitPoint = .center) -> some VisualEffect { EmptyVisualEffect() }
    public func offset(x: CGFloat = 0, y: CGFloat = 0) -> some VisualEffect { EmptyVisualEffect() }
    public func offset(_ offset: CGSize) -> some VisualEffect { EmptyVisualEffect() }
    public func blur(radius: CGFloat, opaque: Bool = false) -> some VisualEffect { EmptyVisualEffect() }
    public func rotationEffect(_ angle: Angle, anchor: UnitPoint = .center) -> some VisualEffect { EmptyVisualEffect() }
}

// MARK: Scenes
public protocol Scene { associatedtype Body: Scene; @SceneBuilder @MainActor var body: Self.Body { get } }
extension Never: Scene {}
@resultBuilder public struct SceneBuilder { public static func buildBlock<S: Scene>(_ s: S) -> S { s }; public static func buildExpression<S: Scene>(_ s: S) -> S { s } }
public struct WindowGroup<Content: View>: Scene { public typealias Body = Never; public var body: Never { fatalError() }; public init(@ViewBuilder content: () -> Content) {} }
public protocol App { associatedtype Body: Scene; @SceneBuilder @MainActor var body: Self.Body { get }; @MainActor init() }
extension App { public static func main() {} }

// MARK: UIViewRepresentable
public struct UIViewRepresentableContext<R: UIViewRepresentable> { public var coordinator: R.Coordinator { fatalError() }; public var environment: EnvironmentValues { EnvironmentValues() } }
public protocol UIViewRepresentable: View where Body == Never {
    associatedtype UIViewType: UIView
    associatedtype Coordinator = Void
    typealias Context = UIViewRepresentableContext<Self>
    func makeUIView(context: Self.Context) -> Self.UIViewType
    func updateUIView(_ uiView: Self.UIViewType, context: Self.Context)
    func makeCoordinator() -> Self.Coordinator
    static func dismantleUIView(_ uiView: Self.UIViewType, coordinator: Self.Coordinator)
}
extension UIViewRepresentable where Coordinator == Void { public func makeCoordinator() -> Void {} }
extension UIViewRepresentable { public static func dismantleUIView(_ uiView: Self.UIViewType, coordinator: Self.Coordinator) {}; public var body: Never { fatalError() } }

// MARK: Modifiers
public enum HoverEffect: Sendable { case automatic, highlight, lift }
public struct TextSelectability { }
public protocol TextSelectabilityProtocol {}
public struct EnabledTextSelectability: TextSelectabilityProtocol {}
public struct DisabledTextSelectability: TextSelectabilityProtocol {}
extension TextSelectabilityProtocol where Self == EnabledTextSelectability { public static var enabled: EnabledTextSelectability { EnabledTextSelectability() } }
extension TextSelectabilityProtocol where Self == DisabledTextSelectability { public static var disabled: DisabledTextSelectability { DisabledTextSelectability() } }
public struct SafeAreaRegions: OptionSet, Sendable { public let rawValue: UInt; public init(rawValue: UInt) { self.rawValue = rawValue }; public static let all = SafeAreaRegions(rawValue: 7), container = SafeAreaRegions(rawValue: 1), keyboard = SafeAreaRegions(rawValue: 2) }
public struct ContentMarginPlacement: Sendable { public static let automatic = ContentMarginPlacement(), scrollContent = ContentMarginPlacement(), scrollIndicators = ContentMarginPlacement() }
public struct PresentationDetent: Hashable, Sendable { public static let large = PresentationDetent(), medium = PresentationDetent(); public static func height(_ h: CGFloat) -> PresentationDetent { .large } }
public struct ScrollIndicatorVisibility: Sendable { public static let automatic = ScrollIndicatorVisibility(), visible = ScrollIndicatorVisibility(), hidden = ScrollIndicatorVisibility(), never = ScrollIndicatorVisibility() }
public struct ScrollBounceBehavior: Sendable { public static let automatic = ScrollBounceBehavior(), always = ScrollBounceBehavior(), basedOnSize = ScrollBounceBehavior() }
public struct BlendMode: Sendable { public static let normal = BlendMode(), multiply = BlendMode(), plusLighter = BlendMode() }
public struct Anchor<Value>: Equatable { public static func == (a: Self, b: Self) -> Bool { true }; public struct Source {} }
extension Anchor.Source where Value == CGRect { public static var bounds: Anchor<CGRect>.Source { Anchor<CGRect>.Source() }; public static func rect(_ r: CGRect) -> Anchor<CGRect>.Source { Anchor<CGRect>.Source() } }
extension Anchor.Source where Value == CGPoint { public static var center: Anchor<CGPoint>.Source { Anchor<CGPoint>.Source() }; public static var top: Anchor<CGPoint>.Source { Anchor<CGPoint>.Source() } }
public enum TitleVisibility {}
extension View {
    public func frame(width: CGFloat? = nil, height: CGFloat? = nil, alignment: Alignment = .center) -> some View { _V() }
    public func frame(minWidth: CGFloat? = nil, idealWidth: CGFloat? = nil, maxWidth: CGFloat? = nil, minHeight: CGFloat? = nil, idealHeight: CGFloat? = nil, maxHeight: CGFloat? = nil, alignment: Alignment = .center) -> some View { _V() }
    public func padding(_ insets: EdgeInsets) -> some View { _V() }
    public func padding(_ edges: Edge.Set = .all, _ length: CGFloat? = nil) -> some View { _V() }
    public func padding(_ length: CGFloat) -> some View { _V() }
    public func foregroundStyle<S: ShapeStyle>(_ style: S) -> some View { _V() }
    public func foregroundStyle<S1: ShapeStyle, S2: ShapeStyle>(_ primary: S1, _ secondary: S2) -> some View { _V() }
    public func foregroundColor(_ color: Color?) -> some View { _V() }
    public func font(_ font: Font?) -> some View { _V() }
    public func fontWeight(_ weight: Font.Weight?) -> some View { _V() }
    public func bold(_ isActive: Bool = true) -> some View { _V() }
    public func monospacedDigit() -> some View { _V() }
    public func monospaced(_ isActive: Bool = true) -> some View { _V() }
    public func fixedSize() -> some View { _V() }
    public func fixedSize(horizontal: Bool, vertical: Bool) -> some View { _V() }
    public func opacity(_ opacity: Double) -> some View { _V() }
    public func disabled(_ disabled: Bool) -> some View { _V() }
    public func animation<V: Equatable>(_ animation: Animation?, value: V) -> some View { _V() }
    public func animation<V>(_ animation: Animation?, @ViewBuilder body: (PlaceholderContentView<Self>) -> V) -> some View where V: View { _V() }
    public func transition(_ t: AnyTransition) -> some View { _V() }
    public func transition<T: Transition>(_ transition: T) -> some View { _V() }
    public func buttonStyle<S: ButtonStyle>(_ style: S) -> some View { _V() }
    public func buttonStyle<S: PrimitiveButtonStyle>(_ style: S) -> some View { _V() }
    public func buttonBorderShape(_ shape: ButtonBorderShape) -> some View { _V() }
    public func labelStyle<S: LabelStyle>(_ style: S) -> some View { _V() }
    public func toggleStyle<S: ToggleStyle>(_ style: S) -> some View { _V() }
    public func multilineTextAlignment(_ alignment: TextAlignment) -> some View { _V() }
    public func lineLimit(_ number: Int?) -> some View { _V() }
    public func lineLimit(_ limit: Int, reservesSpace: Bool) -> some View { _V() }
    public func lineLimit(_ limit: ClosedRange<Int>) -> some View { _V() }
    public func lineLimit(_ limit: PartialRangeFrom<Int>) -> some View { _V() }
    public func lineSpacing(_ lineSpacing: CGFloat) -> some View { _V() }
    public func minimumScaleFactor(_ factor: CGFloat) -> some View { _V() }
    public func truncationMode(_ mode: Text.TruncationMode) -> some View { _V() }
    public func tracking(_ tracking: CGFloat) -> some View { _V() }
    public func kerning(_ kerning: CGFloat) -> some View { _V() }
    public func textCase(_ textCase: Text.Case?) -> some View { _V() }
    public func textSelection<S: TextSelectabilityProtocol>(_ selectability: S) -> some View { _V() }
    public func imageScale(_ scale: Image.Scale) -> some View { _V() }
    public func symbolVariant(_ variant: SymbolVariants) -> some View { _V() }
    public func background<V: View>(alignment: Alignment = .center, @ViewBuilder content: () -> V) -> some View { _V() }
    public func background<S: ShapeStyle>(_ style: S, ignoresSafeAreaEdges edges: Edge.Set = .all) -> some View { _V() }
    public func background<S: ShapeStyle, T: Shape>(_ style: S, in shape: T, fillStyle: FillStyle = FillStyle()) -> some View { _V() }
    public func background(ignoresSafeAreaEdges edges: Edge.Set = .all) -> some View { _V() }
    @available(iOS, deprecated: 100000.0) @_disfavoredOverload public func background<B: View>(_ background: B, alignment: Alignment = .center) -> some View { _V() }
    @available(iOS, deprecated: 100000.0) @_disfavoredOverload public func overlay<O: View>(_ overlay: O, alignment: Alignment = .center) -> some View { _V() }
    public func overlay<V: View>(alignment: Alignment = .center, @ViewBuilder content: () -> V) -> some View { _V() }
    public func overlay<S: ShapeStyle>(_ style: S, ignoresSafeAreaEdges edges: Edge.Set = .all) -> some View { _V() }
    public func overlay<S: ShapeStyle, T: Shape>(_ style: S, in shape: T, fillStyle: FillStyle = FillStyle()) -> some View { _V() }
    public func mask<V: View>(alignment: Alignment = .center, @ViewBuilder _ mask: () -> V) -> some View { _V() }
    public func clipShape<S: Shape>(_ shape: S, style: FillStyle = FillStyle()) -> some View { _V() }
    public func clipped(antialiased: Bool = false) -> some View { _V() }
    public func contentShape<S: Shape>(_ shape: S, eoFill: Bool = false) -> some View { _V() }
    public func contentShape<S: Shape>(_ kind: ContentShapeKinds, _ shape: S, eoFill: Bool = false) -> some View { _V() }
    public func shadow(color: Color = Color(white: 0, opacity: 0.33), radius: CGFloat, x: CGFloat = 0, y: CGFloat = 0) -> some View { _V() }
    public func rotationEffect(_ angle: Angle, anchor: UnitPoint = .center) -> some View { _V() }
    public func scaleEffect(_ s: CGFloat, anchor: UnitPoint = .center) -> some View { _V() }
    public func scaleEffect(_ scale: CGSize, anchor: UnitPoint = .center) -> some View { _V() }
    public func scaleEffect(x: CGFloat = 1.0, y: CGFloat = 1.0, anchor: UnitPoint = .center) -> some View { _V() }
    public func offset(_ offset: CGSize) -> some View { _V() }
    public func offset(x: CGFloat = 0, y: CGFloat = 0) -> some View { _V() }
    public func blur(radius: CGFloat, opaque: Bool = false) -> some View { _V() }
    public func saturation(_ amount: Double) -> some View { _V() }
    public func compositingGroup() -> some View { _V() }
    public func drawingGroup(opaque: Bool = false) -> some View { _V() }
    public func blendMode(_ blendMode: BlendMode) -> some View { _V() }
    public func zIndex(_ value: Double) -> some View { _V() }
    public func layoutPriority(_ value: Double) -> some View { _V() }
    public func aspectRatio(_ aspectRatio: CGFloat? = nil, contentMode: ContentMode) -> some View { _V() }
    public func aspectRatio(_ aspectRatio: CGSize, contentMode: ContentMode) -> some View { _V() }
    public func scaledToFit() -> some View { _V() }
    public func scaledToFill() -> some View { _V() }
    public func alignmentGuide(_ g: HorizontalAlignment, computeValue: @escaping (ViewDimensions) -> CGFloat) -> some View { _V() }
    public func alignmentGuide(_ g: VerticalAlignment, computeValue: @escaping (ViewDimensions) -> CGFloat) -> some View { _V() }
    public func ignoresSafeArea(_ regions: SafeAreaRegions = .all, edges: Edge.Set = .all) -> some View { _V() }
    public func safeAreaInset<V: View>(edge: VerticalEdge, alignment: HorizontalAlignment = .center, spacing: CGFloat? = nil, @ViewBuilder content: () -> V) -> some View { _V() }
    public func safeAreaInset<V: View>(edge: HorizontalEdge, alignment: VerticalAlignment = .center, spacing: CGFloat? = nil, @ViewBuilder content: () -> V) -> some View { _V() }
    public func safeAreaPadding(_ edges: Edge.Set = .all, _ length: CGFloat? = nil) -> some View { _V() }
    @available(iOS 26.0, *) public func safeAreaBar<V: View>(edge: VerticalEdge, alignment: HorizontalAlignment = .center, spacing: CGFloat? = nil, @ViewBuilder content: () -> V) -> some View { _V() }
    @available(iOS 26.0, *) public func safeAreaBar<V: View>(edge: HorizontalEdge, alignment: VerticalAlignment = .center, spacing: CGFloat? = nil, @ViewBuilder content: () -> V) -> some View { _V() }
    public func contentMargins(_ edges: Edge.Set = .all, _ insets: EdgeInsets, for placement: ContentMarginPlacement = .automatic) -> some View { _V() }
    public func contentMargins(_ edges: Edge.Set = .all, _ length: CGFloat?, for placement: ContentMarginPlacement = .automatic) -> some View { _V() }
    public func contentMargins(_ length: CGFloat, for placement: ContentMarginPlacement = .automatic) -> some View { _V() }
    public func scrollIndicators(_ visibility: ScrollIndicatorVisibility, axes: Axis.Set = [.vertical, .horizontal]) -> some View { _V() }
    public func scrollBounceBehavior(_ behavior: ScrollBounceBehavior, axes: Axis.Set = [.vertical]) -> some View { _V() }
    public func scrollContentBackground(_ visibility: Visibility) -> some View { _V() }
    public func listRowInsets(_ insets: EdgeInsets?) -> some View { _V() }
    public func listRowBackground<V: View>(_ view: V?) -> some View { _V() }
    @available(iOS 17.0, *) public func selectionDisabled(_ isDisabled: Bool = true) -> some View { _V() }
    public func allowsHitTesting(_ enabled: Bool) -> some View { _V() }
    public func hidden() -> some View { _V() }
    public func id<ID: Hashable>(_ id: ID) -> some View { _V() }
    public func tag<V: Hashable>(_ tag: V) -> some View { _V() }
    public func tint(_ tint: Color?) -> some View { _V() }
    public func tint<S: ShapeStyle>(_ tint: S?) -> some View { _V() }
    public func controlSize(_ controlSize: ControlSize) -> some View { _V() }
    public func dynamicTypeSize(_ size: DynamicTypeSize) -> some View { _V() }
    public func dynamicTypeSize<T: RangeExpression>(_ range: T) -> some View where T.Bound == DynamicTypeSize { _V() }
    public func preferredColorScheme(_ colorScheme: ColorScheme?) -> some View { _V() }
    public func environment<V>(_ keyPath: WritableKeyPath<EnvironmentValues, V>, _ value: V) -> some View { _V() }
    public func environment<T: AnyObject & Observable>(_ object: T?) -> some View { _V() }
    public func environmentObject<T: ObservableObject>(_ object: T) -> some View { _V() }
    public func transaction(_ transform: @escaping (inout Transaction) -> Void) -> some View { _V() }
    public func transaction<V: Equatable>(value: V, _ transform: @escaping (inout Transaction) -> Void) -> some View { _V() }
    public func contentTransition(_ transition: ContentTransition) -> some View { _V() }
    public func matchedGeometryEffect<ID: Hashable>(id: ID, in namespace: Namespace.ID, properties: MatchedGeometryProperties = .frame, anchor: UnitPoint = .center, isSource: Bool = true) -> some View { _V() }
    public func visualEffect<E: VisualEffect>(_ effect: @escaping @Sendable (EmptyVisualEffect, GeometryProxy) -> E) -> some View { _V() }
    public func hoverEffect(_ effect: HoverEffect = .automatic, isEnabled: Bool = true) -> some View { _V() }
    public func keyboardShortcut(_ key: KeyEquivalent, modifiers: EventModifiers = .command) -> some View { _V() }
    public func help(_ textKey: LocalizedStringKey) -> some View { _V() }
    @_disfavoredOverload public func help<S: StringProtocol>(_ text: S) -> some View { _V() }
    public func help(_ text: Text) -> some View { _V() }
    public func sensoryFeedback<T: Equatable>(_ feedback: SensoryFeedback, trigger: T) -> some View { _V() }
    public func sensoryFeedback<T: Equatable>(_ feedback: SensoryFeedback, trigger: T, condition: @escaping (T, T) -> Bool) -> some View { _V() }
    public func sensoryFeedback<T: Equatable>(trigger: T, _ feedback: @escaping (T, T) -> SensoryFeedback?) -> some View { _V() }
    public func sensoryFeedback<T: Equatable>(trigger: T, _ feedback: @escaping () -> SensoryFeedback?) -> some View { _V() }

    // Lifecycle
    public func onAppear(perform action: (() -> Void)? = nil) -> some View { _V() }
    public func onDisappear(perform action: (() -> Void)? = nil) -> some View { _V() }
    public func onChange<V: Equatable>(of value: V, initial: Bool = false, _ action: @escaping (V, V) -> Void) -> some View { _V() }
    public func onChange<V: Equatable>(of value: V, initial: Bool = false, _ action: @escaping () -> Void) -> some View { _V() }
    public func interactiveDismissDisabled(_ isDisabled: Bool = true) -> some View { _V() }
    public func onReceive<P: Publisher>(_ publisher: P, perform action: @escaping (P.Output) -> Void) -> some View where P.Failure == Never { _V() }
    public func task(priority: TaskPriority = .userInitiated, _ action: @escaping @Sendable () async -> Void) -> some View { _V() }
    public func task<T: Equatable>(id value: T, priority: TaskPriority = .userInitiated, _ action: @escaping @Sendable () async -> Void) -> some View { _V() }
    public func onTapGesture(count: Int = 1, perform action: @escaping () -> Void) -> some View { _V() }
    public func refreshable(action: @escaping @Sendable () async -> Void) -> some View { _V() }
    public func onGeometryChange<T: Equatable>(for type: T.Type, of transform: @escaping (GeometryProxy) -> T, action: @escaping (T) -> Void) -> some View { _V() }
    public func onGeometryChange<T: Equatable>(for type: T.Type, of transform: @escaping (GeometryProxy) -> T, action: @escaping (T, T) -> Void) -> some View { _V() }

    // Preferences
    public func preference<K: PreferenceKey>(key: K.Type = K.self, value: K.Value) -> some View { _V() }
    public func transformPreference<K: PreferenceKey>(_ key: K.Type = K.self, _ callback: @escaping (inout K.Value) -> Void) -> some View { _V() }
    public func onPreferenceChange<K: PreferenceKey>(_ key: K.Type = K.self, perform action: @escaping @Sendable (K.Value) -> Void) -> some View where K.Value: Equatable { _V() }
    public func overlayPreferenceValue<K: PreferenceKey, V: View>(_ key: K.Type, alignment: Alignment = .center, @ViewBuilder _ transform: @escaping (K.Value) -> V) -> some View { _V() }
    public func backgroundPreferenceValue<K: PreferenceKey, V: View>(_ key: K.Type, alignment: Alignment = .center, @ViewBuilder _ transform: @escaping (K.Value) -> V) -> some View { _V() }
    public func anchorPreference<A, K: PreferenceKey>(key _: K.Type = K.self, value: Anchor<A>.Source, transform: @escaping (Anchor<A>) -> K.Value) -> some View { _V() }

    // Presentation
    public func sheet<Item: Identifiable, Content: View>(item: Binding<Item?>, onDismiss: (() -> Void)? = nil, @ViewBuilder content: @escaping (Item) -> Content) -> some View { _V() }
    public func sheet<Content: View>(isPresented: Binding<Bool>, onDismiss: (() -> Void)? = nil, @ViewBuilder content: @escaping () -> Content) -> some View { _V() }
    public func presentationDetents(_ detents: Set<PresentationDetent>) -> some View { _V() }
    public func alert<A: View, M: View>(_ titleKey: LocalizedStringKey, isPresented: Binding<Bool>, @ViewBuilder actions: () -> A, @ViewBuilder message: () -> M) -> some View { _V() }
    @_disfavoredOverload public func alert<S: StringProtocol, A: View, M: View>(_ title: S, isPresented: Binding<Bool>, @ViewBuilder actions: () -> A, @ViewBuilder message: () -> M) -> some View { _V() }
    public func alert<A: View>(_ titleKey: LocalizedStringKey, isPresented: Binding<Bool>, @ViewBuilder actions: () -> A) -> some View { _V() }
    @_disfavoredOverload public func alert<S: StringProtocol, A: View>(_ title: S, isPresented: Binding<Bool>, @ViewBuilder actions: () -> A) -> some View { _V() }
    public func confirmationDialog<A: View>(_ titleKey: LocalizedStringKey, isPresented: Binding<Bool>, titleVisibility: Visibility = .automatic, @ViewBuilder actions: () -> A) -> some View { _V() }
    public func confirmationDialog<A: View, M: View>(_ titleKey: LocalizedStringKey, isPresented: Binding<Bool>, titleVisibility: Visibility = .automatic, @ViewBuilder actions: () -> A, @ViewBuilder message: () -> M) -> some View { _V() }
    @_disfavoredOverload public func confirmationDialog<S: StringProtocol, A: View>(_ title: S, isPresented: Binding<Bool>, titleVisibility: Visibility = .automatic, @ViewBuilder actions: () -> A) -> some View { _V() }
    @_disfavoredOverload public func confirmationDialog<S: StringProtocol, A: View, M: View>(_ title: S, isPresented: Binding<Bool>, titleVisibility: Visibility = .automatic, @ViewBuilder actions: () -> A, @ViewBuilder message: () -> M) -> some View { _V() }

    // Navigation
    public func navigationTitle(_ titleKey: LocalizedStringKey) -> some View { _V() }
    @_disfavoredOverload public func navigationTitle<S: StringProtocol>(_ title: S) -> some View { _V() }
    public func navigationTitle(_ title: Text) -> some View { _V() }
    public func navigationBarTitleDisplayMode(_ displayMode: NavigationBarItem.TitleDisplayMode) -> some View { _V() }
    public func toolbarTitleDisplayMode(_ mode: ToolbarTitleDisplayMode) -> some View { _V() }
    public func navigationBarBackButtonHidden(_ hidesBackButton: Bool = true) -> some View { _V() }
    public func navigationDestination<D: Hashable, C: View>(for data: D.Type, @ViewBuilder destination: @escaping (D) -> C) -> some View { _V() }
    public func navigationDestination<V: View>(isPresented: Binding<Bool>, @ViewBuilder destination: () -> V) -> some View { _V() }
    public func toolbar<Content: View>(@ViewBuilder content: () -> Content) -> some View { _V() }
    public func toolbar<Content: ToolbarContent>(@ToolbarContentBuilder content: () -> Content) -> some View { _V() }
    public func toolbar(_ visibility: Visibility, for bars: ToolbarPlacement...) -> some View { _V() }
    public func toolbarBackground(_ visibility: Visibility, for bars: ToolbarPlacement...) -> some View { _V() }
    public func toolbarBackground<S: ShapeStyle>(_ style: S, for bars: ToolbarPlacement...) -> some View { _V() }
    public func tabItem<V: View>(@ViewBuilder _ label: () -> V) -> some View { _V() }
    @available(iOS 26.0, *) public func tabBarMinimizeBehavior(_ behavior: TabBarMinimizeBehavior) -> some View { _V() }
    @available(iOS 26.0, *) public func scrollEdgeEffectStyle(_ style: ScrollEdgeEffectStyle?, for edges: Edge.Set) -> some View { _V() }
    @available(iOS 26.0, *) public func scrollEdgeEffectHidden(_ hidden: Bool = true, for edges: Edge.Set = .all) -> some View { _V() }
    @available(iOS 26.0, *) public func glassEffect(_ glass: Glass = .regular, in shape: some Shape = DefaultGlassEffectShape()) -> some View { _V() }
    @available(iOS 26.0, *) public func glassEffectID(_ id: (some Hashable & Sendable)?, in namespace: Namespace.ID) -> some View { _V() }
    @available(iOS 26.0, *) public func glassEffectUnion(id: (some Hashable & Sendable)?, namespace: Namespace.ID) -> some View { _V() }
    @available(iOS 26.0, *) public func glassEffectTransition(_ transition: GlassEffectTransition) -> some View { _V() }
    @available(iOS 26.0, *) public func backgroundExtensionEffect() -> some View { _V() }

    // Accessibility
    public func accessibilityHidden(_ hidden: Bool) -> some View { _V() }
    public func accessibilityElement(children: AccessibilityChildBehavior = .ignore) -> some View { _V() }
    public func accessibilityLabel(_ label: Text) -> some View { _V() }
    public func accessibilityLabel(_ labelKey: LocalizedStringKey) -> some View { _V() }
    @_disfavoredOverload public func accessibilityLabel<S: StringProtocol>(_ label: S) -> some View { _V() }
    public func accessibilityValue(_ valueDescription: Text) -> some View { _V() }
    public func accessibilityValue(_ valueKey: LocalizedStringKey) -> some View { _V() }
    @_disfavoredOverload public func accessibilityValue<S: StringProtocol>(_ value: S) -> some View { _V() }
    public func accessibilityHint(_ hint: Text) -> some View { _V() }
    public func accessibilityHint(_ hintKey: LocalizedStringKey) -> some View { _V() }
    @_disfavoredOverload public func accessibilityHint<S: StringProtocol>(_ hint: S) -> some View { _V() }
    public func accessibilityAddTraits(_ traits: AccessibilityTraits) -> some View { _V() }
    public func accessibilityRemoveTraits(_ traits: AccessibilityTraits) -> some View { _V() }
    public func accessibilityIdentifier(_ identifier: String) -> some View { _V() }
    public func accessibilitySortPriority(_ sortPriority: Double) -> some View { _V() }
    public func accessibilityHeading(_ level: AccessibilityHeadingLevel) -> some View { _V() }
    public func accessibilityInputLabels(_ inputLabels: [Text]) -> some View { _V() }
    @_disfavoredOverload public func accessibilityInputLabels<S: StringProtocol>(_ inputLabels: [S]) -> some View { _V() }
    public func accessibilityAction(_ actionKind: AccessibilityActionKind = .default, _ handler: @escaping () -> Void) -> some View { _V() }
    public func accessibilityAction(named nameKey: LocalizedStringKey, _ handler: @escaping () -> Void) -> some View { _V() }
    @_disfavoredOverload public func accessibilityAction<S: StringProtocol>(named name: S, _ handler: @escaping () -> Void) -> some View { _V() }
    public func accessibilityAdjustableAction(_ handler: @escaping (AccessibilityAdjustmentDirection) -> Void) -> some View { _V() }
    public func accessibilityRepresentation<V: View>(@ViewBuilder representation: () -> V) -> some View { _V() }
    public func accessibilityChildren<V: View>(@ViewBuilder children: () -> V) -> some View { _V() }
    public func accessibilityShowsLargeContentViewer() -> some View { _V() }
    public func accessibilityShowsLargeContentViewer<V: View>(@ViewBuilder _ largeContentView: () -> V) -> some View { _V() }
    public func accessibilityRespondsToUserInteraction(_ respondsToUserInteraction: Bool = true) -> some View { _V() }
}
public struct PlaceholderContentView<Value>: View { public typealias Body = Never; public var body: Never { fatalError() } }
public struct MatchedGeometryProperties: OptionSet, Sendable { public let rawValue: UInt32; public init(rawValue: UInt32) { self.rawValue = rawValue }; public static let position = MatchedGeometryProperties(rawValue: 1), size = MatchedGeometryProperties(rawValue: 2), frame = MatchedGeometryProperties(rawValue: 3) }
public struct ContentShapeKinds: OptionSet, Sendable { public let rawValue: Int; public init(rawValue: Int) { self.rawValue = rawValue }; public static let interaction = ContentShapeKinds(rawValue: 1), hoverEffect = ContentShapeKinds(rawValue: 2), accessibility = ContentShapeKinds(rawValue: 4) }

public struct SymbolVariants: Hashable, Sendable { public static let none = SymbolVariants(), fill = SymbolVariants(), circle = SymbolVariants(), slash = SymbolVariants() }

// MARK: SPEC10 (speed test motion components) — minimal stand-ins for the real SwiftUI API.
// Gestures (iOS 13+; `DragGesture.init(minimumDistance:coordinateSpace: some CoordinateSpaceProtocol)` iOS 17+).
public struct GestureMask: OptionSet, Sendable {
    public let rawValue: UInt; public init(rawValue: UInt) { self.rawValue = rawValue }
    public static let none = GestureMask([]), gesture = GestureMask(rawValue: 1), subviews = GestureMask(rawValue: 2), all = GestureMask(rawValue: 3)
}
public protocol Gesture { associatedtype Value }
public struct _ChangedGesture<G: Gesture>: Gesture { public typealias Value = G.Value }
public struct _EndedGesture<G: Gesture>: Gesture { public typealias Value = G.Value }
extension Gesture where Value: Equatable {
    public func onChanged(_ action: @escaping (Value) -> Void) -> _ChangedGesture<Self> { fatalError() }
}
extension Gesture {
    public func onEnded(_ action: @escaping (Value) -> Void) -> _EndedGesture<Self> { fatalError() }
}
public struct DragGesture: Gesture {
    public struct Value: Equatable, Sendable {
        public var time: Date; public var location: CGPoint; public var startLocation: CGPoint
        public var translation: CGSize { .zero }; public var velocity: CGSize { .zero }
        public var predictedEndLocation: CGPoint { .zero }; public var predictedEndTranslation: CGSize { .zero }
    }
    public var minimumDistance: CGFloat
    public init(minimumDistance: CGFloat = 10, coordinateSpace: some CoordinateSpaceProtocol = .local) { self.minimumDistance = minimumDistance }
}
extension View {
    public func gesture<T: Gesture>(_ gesture: T, including mask: GestureMask = .all) -> some View { _V() }
    public func simultaneousGesture<T: Gesture>(_ gesture: T, including mask: GestureMask = .all) -> some View { _V() }
    public func highPriorityGesture<T: Gesture>(_ gesture: T, including mask: GestureMask = .all) -> some View { _V() }
    // iOS 17+: `coordinateSpace(_ name: NamedCoordinateSpace)`.
    public func coordinateSpace(_ name: NamedCoordinateSpace) -> some View { _V() }
    public func position(x: CGFloat = 0, y: CGFloat = 0) -> some View { _V() }
    public func position(_ position: CGPoint) -> some View { _V() }
}
// Transitions (iOS 13+): `AnyTransition.modifier(active:identity:)`.
extension AnyTransition {
    public static func modifier<E: ViewModifier>(active: E, identity: E) -> AnyTransition { AnyTransition() }
}
// Popovers (iOS 13+) and their compact adaptation (iOS 16.4+).
public struct PopoverAttachmentAnchor { public static func rect(_ r: Anchor<CGRect>.Source) -> PopoverAttachmentAnchor { PopoverAttachmentAnchor() }; public static func point(_ p: UnitPoint) -> PopoverAttachmentAnchor { PopoverAttachmentAnchor() } }
public struct PresentationAdaptation: Sendable { public static let automatic = PresentationAdaptation(), none = PresentationAdaptation(), popover = PresentationAdaptation(), sheet = PresentationAdaptation(), fullScreenCover = PresentationAdaptation() }
extension View {
    public func popover<Content: View>(isPresented: Binding<Bool>, attachmentAnchor: PopoverAttachmentAnchor = .rect(.bounds), @ViewBuilder content: @escaping () -> Content) -> some View { _V() }
    public func presentationCompactAdaptation(_ adaptation: PresentationAdaptation) -> some View { _V() }
}
// Text rendering (iOS 18+): TextRenderer, Text.Layout, GraphicsContext.
public struct GraphicsContext {
    public var opacity: Double { get { 1 } set {} }
    public struct Filter: Sendable { public static func blur(radius: CGFloat, options: BlurOptions = BlurOptions()) -> Filter { Filter() } }
    public struct BlurOptions: OptionSet, Sendable { public let rawValue: UInt32; public init(rawValue: UInt32) { self.rawValue = rawValue }; public static let opaque = BlurOptions(rawValue: 1), dithersResult = BlurOptions(rawValue: 2) }
    public struct FilterOptions: OptionSet, Sendable { public let rawValue: UInt32; public init(rawValue: UInt32) { self.rawValue = rawValue }; public static let linearColor = FilterOptions(rawValue: 1) }
    public struct DrawingOptions: OptionSet, Sendable { public let rawValue: UInt32; public init(rawValue: UInt32) { self.rawValue = rawValue }; public static let disablesSubpixelQuantization = DrawingOptions(rawValue: 1) }
    public mutating func addFilter(_ filter: Filter, options: FilterOptions = FilterOptions()) {}
    public mutating func translateBy(x: CGFloat, y: CGFloat) {}
    public struct Shading { public static func color(_ color: Color) -> Shading { Shading() } }
    public func stroke(_ path: Path, with shading: Shading, style: StrokeStyle) {}
    public func stroke(_ path: Path, with shading: Shading, lineWidth: CGFloat = 1) {}
    public func fill(_ path: Path, with shading: Shading) {}
}
public struct Canvas<Symbols>: View {
    public init(opaque: Bool = false, rendersAsynchronously: Bool = false, renderer: @escaping (inout GraphicsContext, CGSize) -> Void) where Symbols == EmptyView {}
    public var body: some View { _V() }
}
extension Text {
    @available(iOS 18.0, *)
    public struct Layout: RandomAccessCollection {
        public var startIndex: Int { 0 }; public var endIndex: Int { 0 }
        public subscript(index: Int) -> Line { fatalError() }
        public var isTruncated: Bool { false }
        public struct TypographicBounds: Equatable, Sendable {
            public var origin: CGPoint; public var width: CGFloat; public var ascent: CGFloat; public var descent: CGFloat; public var leading: CGFloat
            public var rect: CGRect { .zero }
        }
        public struct Line: RandomAccessCollection {
            public var startIndex: Int { 0 }; public var endIndex: Int { 0 }
            public subscript(index: Int) -> Run { fatalError() }
            public var typographicBounds: TypographicBounds { fatalError() }
        }
        public struct Run: RandomAccessCollection {
            public var startIndex: Int { 0 }; public var endIndex: Int { 0 }
            public subscript(index: Int) -> RunSlice { fatalError() }
            public var typographicBounds: TypographicBounds { fatalError() }
        }
        public struct RunSlice {
            public var typographicBounds: TypographicBounds { fatalError() }
        }
    }
}
@available(iOS 18.0, *)
extension GraphicsContext {
    public func draw(_ line: Text.Layout.Line, options: DrawingOptions = DrawingOptions()) {}
    public func draw(_ run: Text.Layout.Run, options: DrawingOptions = DrawingOptions()) {}
    public func draw(_ slice: Text.Layout.RunSlice, options: DrawingOptions = DrawingOptions()) {}
}
@available(iOS 18.0, *)
public protocol TextRenderer: Animatable {
    func draw(layout: Text.Layout, in ctx: inout GraphicsContext)
    var displayPadding: EdgeInsets { get }
}
@available(iOS 18.0, *)
extension TextRenderer { public var displayPadding: EdgeInsets { EdgeInsets() } }
extension View {
    @available(iOS 18.0, *)
    public func textRenderer<T: TextRenderer>(_ renderer: T) -> some View { _V() }
}

// MARK: SPEC11 (wf11/shell) — minimal stand-ins for the real SwiftUI API.
// iOS 14+: `@SceneStorage` (String and RawRepresentable values).
@propertyWrapper public struct SceneStorage<Value>: DynamicProperty {
    @available(*, unavailable) public init() { fatalError() }
    public var wrappedValue: Value { get { fatalError() } nonmutating set {} }
    public var projectedValue: Binding<Value> { fatalError() }
}
extension SceneStorage {
    public init(wrappedValue: Value, _ key: String) where Value == String {}
    public init(wrappedValue: Value, _ key: String) where Value == Bool {}
    public init(wrappedValue: Value, _ key: String) where Value == Int {}
}
// iOS 13+: Picker (Menu is in the Panels block below).
public struct Picker<Label: View, SelectionValue: Hashable, Content: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
}
extension Picker where Label == Text {
    public init(_ titleKey: LocalizedStringKey, selection: Binding<SelectionValue>, @ViewBuilder content: () -> Content) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, selection: Binding<SelectionValue>, @ViewBuilder content: () -> Content) {}
}
extension View {
    // iOS 16+.
    public func presentationDragIndicator(_ visibility: Visibility) -> some View { _V() }
    // iOS 13+.
    public func contextMenu<MenuItems: View>(@ViewBuilder menuItems: () -> MenuItems) -> some View { _V() }
}

// MARK: SPEC11 Panels and 设置 — minimal stand-ins for the real SwiftUI API.
// Menu (iOS 14+): `Menu(content:label:)`, `Menu(_:content:)`; `.menuStyle(_:)` (iOS 14+) with `.button` (iOS 16+).
public struct Menu<Label: View, Content: View>: View {
    public typealias Body = Never; public var body: Never { fatalError() }
    public init(@ViewBuilder content: () -> Content, @ViewBuilder label: () -> Label) {}
}
extension Menu where Label == Text {
    public init(_ titleKey: LocalizedStringKey, @ViewBuilder content: () -> Content) {}
    @_disfavoredOverload public init<S: StringProtocol>(_ title: S, @ViewBuilder content: () -> Content) {}
}
public protocol MenuStyle {}
public struct ButtonMenuStyle: MenuStyle { public init() {} }
public struct DefaultMenuStyle: MenuStyle { public init() {} }
extension MenuStyle where Self == ButtonMenuStyle { public static var button: ButtonMenuStyle { ButtonMenuStyle() } }
extension MenuStyle where Self == DefaultMenuStyle { public static var automatic: DefaultMenuStyle { DefaultMenuStyle() } }
extension View {
    public func menuStyle<S: MenuStyle>(_ style: S) -> some View { _V() }
    // iOS 13+: hides the labels of controls (Toggle) in this view.
    public func labelsHidden() -> some View { _V() }
}
// iOS 16+: `scrollDismissesKeyboard(_ mode: ScrollDismissesKeyboardMode)`.
public struct ScrollDismissesKeyboardMode: Sendable { public static let automatic = ScrollDismissesKeyboardMode(), immediately = ScrollDismissesKeyboardMode(), interactively = ScrollDismissesKeyboardMode(), never = ScrollDismissesKeyboardMode() }
extension View {
    public func scrollDismissesKeyboard(_ mode: ScrollDismissesKeyboardMode) -> some View { _V() }
}

// iOS 13.0+: `open class UIHostingController<Content> : UIViewController where Content : View`.
@MainActor open class UIHostingController<Content: View>: UIViewController {
    public init(rootView: Content) { super.init() }
}
