import SwiftUI

// The Liquid Glass layer (DESIGN-UI §3.7, BRIEF-UI addendum 2). This file is the only place that
// branches on the OS version for glass, scroll edges and tab bar behavior; screens never do.
//
// Glass belongs to the floating control layer only: tab bar, rail, SaveBar, the connect control,
// camera overlay controls. Cards, tiles, tables, charts, rows and callouts stay solid.
//
// iOS 26+: system Liquid Glass (it adapts to Reduce Transparency, Increase Contrast and Reduce
// Motion by itself). iOS 17–25: Materials with the same shapes and e2 depth (a shadow, no ring);
// under Reduce Transparency or Increase Contrast a solid surface with a ring and no shadow
// (GUIDELINES-UI §4.4–4.5).

// MARK: - Glass surface

private struct CuvenGlassModifier<S: Shape>: ViewModifier {
    let shape: S
    let interactive: Bool
    let tint: Color?

    func body(content: Content) -> some View {
        if #available(iOS 26, *) {
            content.glassEffect(glass, in: shape)
        } else {
            content.modifier(GlassFallback(shape: shape, tint: tint))
        }
    }

    @available(iOS 26, *)
    private var glass: Glass {
        var glass = Glass.regular
        if let tint { glass = glass.tint(tint) }
        if interactive { glass = glass.interactive() }
        return glass
    }
}

/// iOS 17–25: a material in the same shape with the e2 shadow and no ring. Reduce Transparency:
/// a solid surface with a hairline ring; Increase Contrast: a solid surface with a 1 pt
/// borderStrong ring; neither has a shadow (never a ring and a shadow together).
private struct GlassFallback<S: Shape>: ViewModifier {
    let shape: S
    let tint: Color?
    @Environment(\.accessibilityReduceTransparency) var reduceTransparency
    @Environment(\.displayScale) var displayScale
    @Environment(\.colorSchemeContrast) var contrast

    func body(content: Content) -> some View {
        let increased = contrast == .increased
        let solid = reduceTransparency || increased
        content
            .background {
                ZStack {
                    if solid {
                        shape.fill(CuvenColor.surface)
                    } else {
                        shape.fill(.regularMaterial)
                    }
                    if let tint {
                        shape.fill(tint)
                    }
                }
                .overlay {
                    if solid {
                        shape.stroke(increased ? CuvenColor.borderStrong : CuvenColor.hairline,
                                     lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
                    }
                }
                .cuvenElevation(solid ? .e0 : .e2)
            }
    }
}

extension View {
    /// Glass on iOS 26+, Material on iOS 17–25, a solid surface with Reduce Transparency.
    /// Apply it after the modifiers that affect the view's appearance (padding, frame).
    func cuvenGlass<S: Shape>(in shape: S, interactive: Bool = false, tint: Color? = nil) -> some View {
        modifier(CuvenGlassModifier(shape: shape, interactive: interactive, tint: tint))
    }

    /// iOS 26: `.glassEffectID(id, in: ns)` so glass shapes morph inside a `CuvenGlassContainer`;
    /// iOS 17–25: `matchedGeometryEffect(id:in:)` on the fallback fill, so it glides.
    func cuvenGlassID<ID: Hashable & Sendable>(_ id: ID, in ns: Namespace.ID) -> some View {
        modifier(GlassIDModifier(id: id, namespace: ns))
    }

    /// iOS 26: the tab bar minimizes while scrolling down (iPhone). Earlier: no change.
    func cuvenTabBarMinimize() -> some View {
        modifier(TabBarMinimizeModifier())
    }

    /// The scroll edge treatment under floating chrome (the sanctioned progressive blur,
    /// GUIDELINES-UI §5.4):
    /// - iOS 27+: the system's automatic scroll edge effect (no modifier; forcing `.soft` no longer
    ///   matches the system look, CRITIQUE-UI B1).
    /// - iOS 26.x only: `.soft` on the top edge, and on the bottom edge when `bottom` is true (a
    ///   SaveBar or other bar floats there); one effect per edge, never `.all`.
    /// - iOS 17–25: one `ProgressiveBlurEdge` under the navigation bar (and above the bottom bar),
    ///   bar height + 16 tall, with the navigation bar background hidden so the blur is not
    ///   doubled.
    /// Put it on the ScrollView, once per screen.
    func cuvenSoftScrollEdges(bottom: Bool = false) -> some View {
        modifier(SoftScrollEdgesModifier(bottom: bottom))
    }

    /// A quiet depth cue for cards while scrolling (§4.2, revised by CRITIQUE-UI I8): as a card
    /// leaves the top of the scroll view it fades to 70 % and scales to 98 %. No blur (the monitor
    /// redraws every second), nothing under Reduce Motion, and tall cards are only affected in
    /// their last 120 pt, so long content stays readable.
    func cuvenScrollDepth() -> some View {
        modifier(ScrollDepthModifier())
    }
}

private struct GlassIDModifier<ID: Hashable & Sendable>: ViewModifier {
    let id: ID
    let namespace: Namespace.ID

    func body(content: Content) -> some View {
        if #available(iOS 26, *) {
            content.glassEffectID(id, in: namespace)
        } else {
            content.matchedGeometryEffect(id: id, in: namespace)
        }
    }
}

private struct TabBarMinimizeModifier: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOS 26, *) {
            content.tabBarMinimizeBehavior(.onScrollDown)
        } else {
            content
        }
    }
}

private struct SoftScrollEdgesModifier: ViewModifier {
    let bottom: Bool

    private var edges: Edge.Set { bottom ? [.top, .bottom] : [.top] }

    func body(content: Content) -> some View {
        if #available(iOS 26, *) {
            if #available(iOS 27, *) {
                content
            } else {
                content.scrollEdgeEffectStyle(.soft, for: edges)
            }
        } else {
            content
                .toolbarBackground(.hidden, for: .navigationBar)
                .overlay {
                    GeometryReader { proxy in
                        VStack(spacing: 0) {
                            ProgressiveBlurEdge(edge: .top, height: proxy.safeAreaInsets.top + Space.m)
                            Spacer(minLength: 0)
                            if bottom {
                                ProgressiveBlurEdge(edge: .bottom, height: proxy.safeAreaInsets.bottom + Space.m)
                            }
                        }
                    }
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
                }
        }
    }
}

private struct ScrollDepthModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) var reduceMotion

    func body(content: Content) -> some View {
        let enabled = !reduceMotion
        content.visualEffect { effect, proxy in
            // 0 while the card's bottom edge is ≥ 120 pt below the scroll view's top, 1 when it
            // reaches the top edge. Outside a scroll view the frame is global, which only
            // matters for a card whose bottom sits in the top 120 pt of the screen.
            let maxY = proxy.frame(in: .scrollView).maxY
            let progress = enabled ? min(max(1 - maxY / 120, 0), 1) : 0
            return effect
                .opacity(Double(1 - 0.3 * progress))
                .scaleEffect(1 - 0.02 * progress, anchor: .bottom)
        }
    }
}

// MARK: - Bars

extension View {
    /// Hosts `bar` on the trailing edge (the floating rail): `safeAreaBar` on iOS 26+, so content
    /// and scroll edge effects make room for it; `safeAreaInset` on iOS 17–25. Vertically
    /// centered.
    func cuvenTrailingBar<Bar: View>(spacing: CGFloat? = 0, @ViewBuilder _ bar: () -> Bar) -> some View {
        modifier(TrailingBarModifier(spacing: spacing, bar: bar()))
    }

    /// Hosts `bar` on the bottom edge (the SaveBar): `safeAreaBar(edge: .bottom)` on iOS 26+,
    /// which also extends the scroll edge effect under it; `safeAreaInset(edge: .bottom)` on
    /// iOS 17–25 (GUIDELINES-UI §1.6). Scroll content is inset so the last row stays reachable.
    func cuvenBottomBar<Bar: View>(spacing: CGFloat? = 0, @ViewBuilder _ bar: () -> Bar) -> some View {
        modifier(BottomBarModifier(spacing: spacing, bar: bar()))
    }

    /// Hides the system tab bar while the floating rail stands in for it, so the two never show
    /// together. Apply it to each tab's content (its NavigationStack), so pushes keep it.
    func cuvenSystemTabBarHidden(_ hidden: Bool) -> some View {
        toolbar(hidden ? .hidden : .automatic, for: .tabBar)
    }
}

private struct TrailingBarModifier<Bar: View>: ViewModifier {
    let spacing: CGFloat?
    let bar: Bar

    func body(content: Content) -> some View {
        if #available(iOS 26, *) {
            content.safeAreaBar(edge: .trailing, alignment: .center, spacing: spacing) { bar }
        } else {
            content.safeAreaInset(edge: .trailing, alignment: .center, spacing: spacing) { bar }
        }
    }
}

private struct BottomBarModifier<Bar: View>: ViewModifier {
    let spacing: CGFloat?
    let bar: Bar

    func body(content: Content) -> some View {
        if #available(iOS 26, *) {
            content.safeAreaBar(edge: .bottom, spacing: spacing) { bar }
        } else {
            content.safeAreaInset(edge: .bottom, spacing: spacing) { bar }
        }
    }
}

/// Where the system's own bars go in this context, as far as the OS can tell
/// (`toolbarVerticalEdge`, iOS 27.1+; GUIDELINES-UI §0.1 and §2.3 "Rail").
enum CuvenSystemBarPlacement: Equatable {
    /// iOS 27.1+: the system places a vertical bar here (iPhone Duo outer display, inner display
    /// in landscape). The system TabView renders as that vertical glass strip.
    case vertical
    /// iOS 27.1+: the system places no vertical bar here (`toolbarVerticalEdge == nil`).
    case noVerticalBar
    /// Before iOS 27.1 the system cannot say, so the system TabView stays in every context.
    case unknown

    /// The custom floating rail may stand in for the system tab bar: regular width, and the
    /// system has said it draws no vertical bar here. Never next to a system bar, and never on
    /// iOS 17–27.0.
    func allowsFloatingRail(_ horizontalSizeClass: UserInterfaceSizeClass?) -> Bool {
        self == .noVerticalBar && horizontalSizeClass == .regular
    }
}

private struct SystemBarPlacementKey: EnvironmentKey {
    static let defaultValue: CuvenSystemBarPlacement = .unknown
}

extension EnvironmentValues {
    /// Where the system places its bars, as the root's `CuvenSystemBarReader` read it.
    var cuvenSystemBarPlacement: CuvenSystemBarPlacement {
        get { self[SystemBarPlacementKey.self] }
        set { self[SystemBarPlacementKey.self] = newValue }
    }
}

// MARK: - Page titles

extension View {
    /// The title of a scrolling page: the system large title, except where the system places its
    /// bars in a vertical strip (iPhone Duo, iOS 27.1+). There the expanded large-title row is
    /// not part of the scroll view's top inset, so the page's first row sits under the title,
    /// blurred by the scroll edge effect. The title then stays large in a bar of fixed height
    /// (`.inlineLarge`), which the content always clears. One modifier chain in both cases, so
    /// folding and rotating keep the page's identity and scroll position.
    func cuvenPageTitle(_ title: String) -> some View {
        modifier(PageTitleModifier(title: title))
    }
}

private struct PageTitleModifier: ViewModifier {
    let title: String
    @Environment(\.cuvenSystemBarPlacement) private var placement

    func body(content: Content) -> some View {
        content
            .navigationTitle(title)
            .toolbarTitleDisplayMode(placement == .vertical ? .inlineLarge : .large)
    }
}

/// Tells its content where the system places its bars (`toolbarVerticalEdge` on iOS 27.1+;
/// `.unknown` before).
struct CuvenSystemBarReader<Content: View>: View {
    private let content: (CuvenSystemBarPlacement) -> Content

    init(@ViewBuilder content: @escaping (_ placement: CuvenSystemBarPlacement) -> Content) {
        self.content = content
    }

    var body: some View {
        if #available(iOS 27.1, *) {
            SystemBarProbe(content: content)
        } else {
            content(.unknown)
        }
    }
}

@available(iOS 27.1, *)
private struct SystemBarProbe<Content: View>: View {
    /// nil where the system places no vertical bar.
    @Environment(\.toolbarVerticalEdge) private var toolbarVerticalEdge
    let content: (CuvenSystemBarPlacement) -> Content

    var body: some View {
        content(toolbarVerticalEdge == nil ? .noVerticalBar : .vertical)
    }
}

// MARK: - Container

/// iOS 26: `GlassEffectContainer(spacing:)` so nearby glass shapes share sampling and morph;
/// earlier: the content unchanged.
struct CuvenGlassContainer<Content: View>: View {
    private let spacing: CGFloat?
    private let content: Content

    init(spacing: CGFloat? = nil, @ViewBuilder content: () -> Content) {
        self.spacing = spacing
        self.content = content()
    }

    var body: some View {
        if #available(iOS 26, *) {
            GlassEffectContainer(spacing: spacing) { content }
        } else {
            content
        }
    }
}

// MARK: - Buttons

/// The glass button: `.glassProminent` (tinted) or `.glass` on iOS 26+; on iOS 17–25 the solid
/// accent capsule (`CuvenPrimaryButtonStyle`) or a material capsule with a hairline. Pressed and
/// highlight states come from the system's interactive glass on 26; the fallbacks scale to 0.97
/// (highlight only under Reduce Motion) and dim to 45 % when disabled.
///
/// Toolbar items stay plain `Label`s on iOS 26+ (the system already draws them as glass and may
/// move them to a vertical bar); use this style for the connect control, the SaveBar and the
/// scanner's overlay controls. `fallbackMinHeight` sizes the iOS 17–25 prominent capsule (56 for
/// the connect control, 44 for the SaveBar's save button).
struct CuvenGlassButtonStyle: PrimitiveButtonStyle {
    let prominent: Bool
    let tint: Color?
    let fallbackMinHeight: CGFloat

    init(prominent: Bool, tint: Color? = nil, fallbackMinHeight: CGFloat = Layout.primaryButtonHeight) {
        self.prominent = prominent
        self.tint = tint
        self.fallbackMinHeight = fallbackMinHeight
    }

    @ViewBuilder
    func makeBody(configuration: Configuration) -> some View {
        if #available(iOS 26, *) {
            if prominent {
                Button(role: configuration.role, action: configuration.trigger) { configuration.label }
                    .buttonStyle(.glassProminent)
                    .tint(tint ?? CuvenColor.accent)
            } else {
                Button(role: configuration.role, action: configuration.trigger) { configuration.label }
                    .buttonStyle(.glass)
                    .tint(tint)
            }
        } else {
            if prominent {
                Button(role: configuration.role, action: configuration.trigger) { configuration.label }
                    .buttonStyle(CuvenPrimaryButtonStyle(tint: tint ?? CuvenColor.accent, minHeight: fallbackMinHeight))
            } else {
                Button(role: configuration.role, action: configuration.trigger) { configuration.label }
                    .buttonStyle(MaterialCapsuleButtonStyle())
            }
        }
    }
}

/// Solid accent capsule (the prominent fallback, and the primary button on content): min 56 for
/// the connect control, 50 inside a card; 20 pt sides; `.headline`.
struct CuvenPrimaryButtonStyle: ButtonStyle {
    var tint: Color = CuvenColor.accent
    var minHeight: CGFloat = Layout.primaryButtonHeight

    func makeBody(configuration: Configuration) -> some View {
        PrimaryButtonBody(configuration: configuration, tint: tint, minHeight: minHeight)
    }
}

private struct PrimaryButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let tint: Color
    let minHeight: CGFloat
    @Environment(\.isEnabled) var isEnabled
    @Environment(\.accessibilityReduceMotion) var reduceMotion

    var body: some View {
        let pressed = configuration.isPressed
        configuration.label
            .cuvenFont(.button)
            .foregroundStyle(CuvenColor.onAccent)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.l)
            .padding(.vertical, Space.s)
            .frame(minHeight: minHeight)
            .background {
                ZStack {
                    Capsule().fill(tint)
                    // Pressed highlight: immediate, never animated (color changes are instant).
                    Capsule().fill(Color.black.opacity(pressed ? 0.14 : 0))
                }
                .transaction { $0.animation = nil }
            }
            .contentShape(Capsule())
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : Motion.press(pressed), value: pressed)
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// Capsule outline button (GUIDELINES-UI §2.3 "Secondary / outline button"): min 44, 16 pt sides
/// (14 on the leading side when an icon leads, since the symbol carries its own side bearing),
/// a 1 pt borderStrong ring, transparent, `.subheadline` semibold in accent (critical text for
/// `.destructive`). Pass `iconLeading` for a `Label` with a symbol; pass a larger `minHeight` and
/// `.button` text for the in-card action that stands in for a primary button.
struct CuvenOutlineButtonStyle: ButtonStyle {
    var minHeight: CGFloat = Layout.minTapTarget
    var iconLeading = false
    var text: CuvenTextStyle = .buttonSmall

    func makeBody(configuration: Configuration) -> some View {
        OutlineButtonBody(configuration: configuration, minHeight: minHeight, iconLeading: iconLeading, text: text)
    }
}

private struct OutlineButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let minHeight: CGFloat
    let iconLeading: Bool
    let text: CuvenTextStyle
    @Environment(\.isEnabled) var isEnabled
    @Environment(\.accessibilityReduceMotion) var reduceMotion

    var body: some View {
        let pressed = configuration.isPressed
        let destructive = configuration.role == .destructive
        configuration.label
            .cuvenFont(text)
            .foregroundStyle(destructive ? CuvenColor.criticalText : CuvenColor.accent)
            .multilineTextAlignment(.center)
            .padding(.leading, iconLeading ? Space.m - Space.hair : Space.m)
            .padding(.trailing, Space.m)
            .padding(.vertical, Space.s)
            .frame(minHeight: minHeight)
            .background {
                Capsule()
                    .fill(pressed ? CuvenColor.sunken : CuvenColor.surface)
                    .transaction { $0.animation = nil }
            }
            .overlay { Capsule().strokeBorder(CuvenColor.borderStrong, lineWidth: 1) }
            .contentShape(Capsule())
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : Motion.press(pressed), value: pressed)
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// iOS 17–25 plain glass fallback: a material capsule with a hairline.
private struct MaterialCapsuleButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        MaterialCapsuleBody(configuration: configuration)
    }
}

private struct MaterialCapsuleBody: View {
    let configuration: ButtonStyleConfiguration
    @Environment(\.isEnabled) var isEnabled
    @Environment(\.accessibilityReduceMotion) var reduceMotion

    var body: some View {
        let pressed = configuration.isPressed
        configuration.label
            .cuvenFont(.button)
            .foregroundStyle(CuvenColor.textPrimary)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.l)
            .padding(.vertical, Space.s)
            .frame(minHeight: Layout.minTapTarget)
            .overlay {
                Capsule().fill(Color.primary.opacity(pressed ? 0.08 : 0))
                    .transaction { $0.animation = nil }
                    .allowsHitTesting(false)
            }
            .cuvenGlass(in: Capsule())
            .contentShape(Capsule())
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(reduceMotion ? nil : Motion.press(pressed), value: pressed)
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// Plain row button style for list rows and NavigationLinks inside cards: keeps the row's own
/// colors (no accent tint on the label) and shows an immediate sunken highlight while pressed.
struct CuvenRowButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .contentShape(Rectangle())
            .background {
                Rectangle()
                    .fill(CuvenColor.sunken.opacity(configuration.isPressed ? 1 : 0))
                    .padding(.horizontal, -Layout.cardPaddingH)
                    .transaction { $0.animation = nil }
            }
    }
}

// MARK: - Progressive blur (iOS 17–25 fallback)

/// A material that fades from opaque at `edge` to clear over `height`, the iOS 17–25 stand-in for
/// the soft scroll edge effect. One layer with an eased mask (no stacked layers; CRITIQUE-UI §4
/// cut 7). Reduce Transparency: a canvas-colored gradient fade instead of blur. Place it as a
/// static sibling of the scrolling content, so a 1 s refresh never re-renders it.
struct ProgressiveBlurEdge: View {
    let edge: VerticalEdge
    let height: CGFloat
    @Environment(\.accessibilityReduceTransparency) var reduceTransparency

    init(edge: VerticalEdge, height: CGFloat) {
        self.edge = edge
        self.height = height
    }

    var body: some View {
        Group {
            if reduceTransparency {
                Rectangle().fill(ramp(CuvenColor.canvas))
            } else {
                Rectangle()
                    .fill(.regularMaterial)
                    .mask { Rectangle().fill(ramp(Color.black)) }
            }
        }
        .frame(height: max(height, 0))
        .frame(maxWidth: .infinity)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    /// An eased ramp (smoothstep-like stops) so the blur has no visible band where it ends.
    private func ramp(_ color: Color) -> LinearGradient {
        let stops: [Gradient.Stop] = [
            .init(color: color, location: 0),
            .init(color: color.opacity(0.92), location: 0.2),
            .init(color: color.opacity(0.7), location: 0.42),
            .init(color: color.opacity(0.38), location: 0.66),
            .init(color: color.opacity(0.12), location: 0.86),
            .init(color: color.opacity(0), location: 1),
        ]
        return LinearGradient(stops: stops,
                              startPoint: edge == .top ? .top : .bottom,
                              endPoint: edge == .top ? .bottom : .top)
    }
}
