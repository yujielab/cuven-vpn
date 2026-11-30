import SwiftUI

// The Liquid Glass layer (DESIGN-UI §3.7, BRIEF-UI addendum 2). This file is the only place that
// branches on the OS version for glass, scroll edges and tab bar behavior; screens never do.
//
// Glass belongs to the floating control layer only: tab bar, rail, SaveBar, the connect control,
// camera overlay controls. Cards, tiles, tables, charts, rows and callouts stay solid.
//
// iOS 26+: system Liquid Glass (it adapts to Reduce Transparency, Increase Contrast and Reduce
// Motion by itself). iOS 17–25: Materials with the same shapes, a hairline and e2 depth; under
// Reduce Transparency a solid surface instead of a material.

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

/// iOS 17–25: a material in the same shape; solid surface with Reduce Transparency.
private struct GlassFallback<S: Shape>: ViewModifier {
    let shape: S
    let tint: Color?
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        content
            .background {
                ZStack {
                    if reduceTransparency {
                        shape.fill(CuvenColor.surface)
                    } else {
                        shape.fill(.regularMaterial)
                    }
                    if let tint {
                        shape.fill(tint)
                    }
                }
                .overlay {
                    shape.stroke(CuvenColor.hairline,
                                 lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
                }
                .cuvenElevation(.e2)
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

    /// The scroll edge treatment under floating chrome (the sanctioned progressive blur):
    /// - iOS 27+: the system's automatic scroll edge effect (no modifier; forcing `.soft` no longer
    ///   matches the system look, CRITIQUE-UI B1).
    /// - iOS 26.x: `.soft` on the top edge, and on the bottom edge when `bottom` is true (a SaveBar
    ///   or other bar floats there).
    /// - iOS 17–25: one `ProgressiveBlurEdge` under the navigation bar (and above the bottom bar),
    ///   with the navigation bar background hidden so the blur is not doubled.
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
                            ProgressiveBlurEdge(edge: .top, height: proxy.safeAreaInsets.top + Space.xs)
                            Spacer(minLength: 0)
                            if bottom {
                                ProgressiveBlurEdge(edge: .bottom, height: proxy.safeAreaInsets.bottom + Space.xl)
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
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        let enabled = !reduceMotion
        content.visualEffect { effect, proxy in
            // 0 while the card's bottom edge is ≥ 120 pt below the scroll view's top, 1 when it
            // reaches the top edge. Outside a scroll view the frame is global, which only
            // matters for a card whose bottom sits in the top 120 pt of the screen.
            let maxY = proxy.frame(in: .scrollView).maxY
            let progress = enabled ? min(max(1 - maxY / 120, 0), 1) : 0
            return effect
                .opacity(1 - 0.3 * progress)
                .scaleEffect(1 - 0.02 * progress, anchor: .bottom)
        }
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
/// scanner's overlay controls.
struct CuvenGlassButtonStyle: PrimitiveButtonStyle {
    let prominent: Bool
    let tint: Color?

    init(prominent: Bool, tint: Color? = nil) {
        self.prominent = prominent
        self.tint = tint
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
                    .buttonStyle(CuvenPrimaryButtonStyle(tint: tint ?? CuvenColor.accent))
            } else {
                Button(role: configuration.role, action: configuration.trigger) { configuration.label }
                    .buttonStyle(MaterialCapsuleButtonStyle())
            }
        }
    }
}

/// Solid accent capsule (the prominent fallback, and the primary button on content).
struct CuvenPrimaryButtonStyle: ButtonStyle {
    var tint: Color = CuvenColor.accent
    var minHeight: CGFloat = 54

    func makeBody(configuration: Configuration) -> some View {
        PrimaryButtonBody(configuration: configuration, tint: tint, minHeight: minHeight)
    }
}

private struct PrimaryButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let tint: Color
    let minHeight: CGFloat
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let pressed = configuration.isPressed
        configuration.label
            .cuvenFont(.button)
            .foregroundStyle(CuvenColor.onAccent)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.xl)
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
            .animation(reduceMotion ? nil : Motion.press, value: pressed)
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// Capsule outline button: 1 pt borderStrong, accent text (critical for `.destructive`).
struct CuvenOutlineButtonStyle: ButtonStyle {
    var minHeight: CGFloat = 48

    func makeBody(configuration: Configuration) -> some View {
        OutlineButtonBody(configuration: configuration, minHeight: minHeight)
    }
}

private struct OutlineButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let minHeight: CGFloat
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let pressed = configuration.isPressed
        let destructive = configuration.role == .destructive
        configuration.label
            .cuvenFont(.button)
            .foregroundStyle(destructive ? CuvenColor.criticalText : CuvenColor.accent)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.l)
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
            .animation(reduceMotion ? nil : Motion.press, value: pressed)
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
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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
            .animation(reduceMotion ? nil : Motion.press, value: pressed)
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
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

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
