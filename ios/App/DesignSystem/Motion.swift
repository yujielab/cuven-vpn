import SwiftUI

/// Motion tokens (GUIDELINES-UI §5.2). Every duration is between 0.12 and 0.55 s with no bounce
/// beyond `extraBounce: 0`. Nothing moves while the app is idle except the connecting halo.
/// Under Reduce Motion the only animation is `reduced` (a short crossfade): no blur, no scale,
/// no movement.
enum Motion {
    /// Layout and state changes.
    static let standard = Animation.smooth(duration: 0.4)
    /// Selection, glass morph, chips.
    static let snappy = Animation.snappy(duration: 0.3, extraBounce: 0)
    /// Press down: scale to 0.97 (color changes are immediate, never animated).
    static let pressIn = Animation.snappy(duration: 0.12, extraBounce: 0)
    /// Release.
    static let pressOut = Animation.smooth(duration: 0.25)
    /// `pressIn` while pressed, `pressOut` on release.
    static func press(_ pressed: Bool) -> Animation { pressed ? pressIn : pressOut }
    /// Crossfades and the outgoing glyph.
    static let fade = Animation.easeOut(duration: 0.18)
    /// Stacked bar widths.
    static let meter = Animation.easeOut(duration: 0.3)
    /// Live number changes: the owner's 120 ms cross-fade (VISUAL11 §2 `tick`, C14), well inside the
    /// 1 s monitor tick.
    static let numeric = Animation.easeOut(duration: 0.12)
    /// Hero halo phases only.
    static let breathe = Animation.easeInOut(duration: 1.6)
    /// The only animation under Reduce Motion.
    static let reduced = Animation.easeInOut(duration: 0.2)
    /// Entrances and reveals (expo-like ease-out).
    static let reveal = Animation.timingCurve(0.16, 1, 0.3, 1, duration: 0.4)

    /// `animation`, or the `reduced` crossfade timing under Reduce Motion.
    static func adaptive(_ animation: Animation, reduceMotion: Bool) -> Animation {
        reduceMotion ? reduced : animation
    }
    /// `snappy`, or nil (no animation) under Reduce Motion: selection jumps.
    static func selection(_ reduceMotion: Bool) -> Animation? { reduceMotion ? nil : snappy }

    /// Swap of a text or section: blur replace, or a crossfade under Reduce Motion.
    static func swap(_ reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : AnyTransition(.blurReplace)
    }

    /// Insert or remove a callout or banner: fade, a short drop from the top and de-blur; a
    /// crossfade under Reduce Motion.
    static func insert(_ reduceMotion: Bool) -> AnyTransition {
        reduceMotion
            ? .opacity
            : AnyTransition.opacity.combined(with: .move(edge: .top)).combined(with: AnyTransition(.blurReplace))
    }

    /// A bottom bar (SaveBar) sliding in and out.
    static func bottomBar(_ reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : AnyTransition.move(edge: .bottom).combined(with: .opacity)
    }

    /// Disclosure content (footer strips): fade plus a short drop from the top.
    static func disclosure(_ reduceMotion: Bool) -> AnyTransition {
        reduceMotion ? .opacity : AnyTransition.opacity.combined(with: .move(edge: .top))
    }

    /// Content transition for live numbers: a cross-fade, never rolling digits (VISUAL11 §6, C14).
    static func numericTransition(_ value: Double, reduceMotion: Bool) -> ContentTransition {
        .opacity
    }
}

/// Live numbers: tabular digits plus a short cross-fade on change (VISUAL11 `tick`; no rolling).
private struct NumericTextModifier: ViewModifier {
    let value: Double?
    @Environment(\.accessibilityReduceMotion) var reduceMotion

    func body(content: Content) -> some View {
        content
            .monospacedDigit()
            .contentTransition(transition)
            .animation(Motion.adaptive(Motion.numeric, reduceMotion: reduceMotion), value: value)
    }

    private var transition: ContentTransition {
        guard let value else { return .identity }
        return Motion.numericTransition(value, reduceMotion: reduceMotion)
    }
}

/// Animations that disappear under Reduce Motion.
private struct MotionAnimationModifier<V: Equatable>: ViewModifier {
    let animation: Animation
    let value: V
    @Environment(\.accessibilityReduceMotion) var reduceMotion

    func body(content: Content) -> some View {
        content.animation(reduceMotion ? Motion.reduced : animation, value: value)
    }
}

extension View {
    /// Tabular digits and a 120 ms cross-fade driven by `value` (nil: no content transition).
    func cuvenNumeric(_ value: Double?) -> some View {
        modifier(NumericTextModifier(value: value))
    }

    /// `.animation(animation, value:)`, replaced by a 0.2 s crossfade timing under Reduce Motion.
    func cuvenAnimation<V: Equatable>(_ animation: Animation = Motion.standard, value: V) -> some View {
        modifier(MotionAnimationModifier(animation: animation, value: value))
    }

    /// Never animate this view in or out (the privacy cover, CRITIQUE-UI I7): it must be fully
    /// opaque in the first frame so the app-switcher snapshot cannot catch it half faded.
    func cuvenUnanimated() -> some View {
        transition(.identity)
            .transaction { $0.animation = nil }
    }
}
