import SwiftUI
import UIKit

// Tokens of the speed test page (SPEC10 §3): series colors, the slider's blue, the packet loss
// bar, the motion brief's animations and the reading fonts. Everything else comes from the
// design system (CuvenColor, Space, Layout, Motion).

// MARK: - Color

extension CuvenColor {
    /// 下载 series (figure 1's orange): the curve, its fill, ↓ arrows. Light, dark, light-HC,
    /// dark-HC; the line holds ≥ 3:1 on the card surface in each.
    static let speedDownload = dynamic(0xD9731F, 0xF0974A, 0xA85A12, 0xFFB26B)
    /// 上传 series (figure 1's purple): the curve, its fill, ↑ arrows.
    static let speedUpload = dynamic(0x8A2FC0, 0xB884F0, 0x6E1FA0, 0xCDA6F7)
    /// The slider's blue (figure 3): its title and the 「正在测速」 label. The page accent's text
    /// colour (VISUAL11 §1.5 accentBlueText), so the screen keeps one blue.
    static let speedAccent = PageColor.accentText
    /// The slider's subtitle: tertiary, 4.5:1 or more at 13 pt (VISUAL11 C2).
    static let speedSubtitle = PageColor.textTertiary
    /// The knob (figure 3 sampled, VISUAL11 §1.5): a vertical gradient from the top to the bottom
    /// colour, with a cyan glow on the trailing side. The white arrow holds ≥ 3:1 on it.
    static let speedKnobTop = dynamic(0x3A81D3, 0x3A81D3, 0x2A66B5, 0x3A81D3)
    static let speedKnobBottom = dynamic(0x6294FA, 0x6294FA, 0x4A78DA, 0x6294FA)
    static let speedKnobGlow = dynamic(0x5FC8F8, 0x5FC8F8, 0x3FA6D8, 0x5FC8F8)
    /// The knob while the slider is disabled (connecting, reconnecting): flat grey.
    static let speedKnobDisabled = dynamic(0xC7C7CC, 0x48484A, 0xAEAEB2, 0x5A5A5E)
    /// The knob's shadow (a tinted, soft contact shadow; black in dark mode).
    static let speedKnobShadow = dynamic(0x1F4FB8, 0x000000, 0x1F4FB8, 0x000000)
    /// The packet loss bar: received (green) and lost (red); white captions ≥ 4.5:1 on green.
    static let lossReceived = dynamic(0x2E7D46, 0x2B7A45, 0x1F6635, 0x226B3A)
    static let lossLost = dynamic(0xD13B2E, 0xE5503F, 0xB02A20, 0xF06A5A)
    /// The grey 「第 90 百分位」 hairline.
    static let speedRule = neutral
}

// MARK: - Motion

/// The motion brief's animations (timings in `SpeedMotionTiming`). Under Reduce Motion the views
/// keep the slider following the finger and the data updates, and replace blur, scale and
/// expansion with `reduced` fades.
enum SpeedMotion {
    static let press = Animation.easeOut(duration: SpeedMotionTiming.press)
    static let pressRelease = Motion.pressOut
    /// A soft spring with no bounce.
    static let slideReturn = Animation.smooth(duration: SpeedMotionTiming.slideReturn)
    static let slideSettle = Animation.snappy(duration: SpeedMotionTiming.slideSettle, extraBounce: 0)
    static let glyph = Animation.easeInOut(duration: SpeedMotionTiming.glyphCrossFade)
    static let status = Animation.easeOut(duration: SpeedMotionTiming.statusAppear)
    static let ring = Animation.easeOut(duration: SpeedMotionTiming.ringComplete)
    static let digit = Animation.easeInOut(duration: SpeedMotionTiming.digitCrossFade)
    static let appear = Animation.easeOut(duration: SpeedMotionTiming.appear)
    static let growth = Animation.easeOut(duration: SpeedMotionTiming.segmentGrowth)
    static let rescale = Animation.smooth(duration: SpeedMotionTiming.rescale)
    static let boundary = Animation.smooth(duration: SpeedMotionTiming.boundary)
    static let expand = Animation.smooth(duration: SpeedMotionTiming.expand)
    static let detailsFade = Animation.easeOut(duration: SpeedMotionTiming.detailsFade)
    static let fadeOut = Animation.easeOut(duration: SpeedMotionTiming.resultsFadeOut)
    static let blurIn = Animation.easeOut(duration: SpeedMotionTiming.blurIn)
    /// The only animation under Reduce Motion.
    static let reduced = Motion.reduced
}

/// Fade with a light blur (the bottom metrics, the slider's status label).
struct SpeedBlurFade: ViewModifier {
    let radius: CGFloat
    let opacity: Double

    func body(content: Content) -> some View {
        content
            .blur(radius: radius)
            .opacity(opacity)
    }
}

extension AnyTransition {
    /// Appears from a `radius` blur to sharp with a fade; a plain fade under Reduce Motion.
    static func speedBlurFade(radius: CGFloat = SpeedMotionTiming.blurInRadius, reduceMotion: Bool) -> AnyTransition {
        reduceMotion
            ? .opacity
            : .modifier(active: SpeedBlurFade(radius: radius, opacity: 0), identity: SpeedBlurFade(radius: 0, opacity: 1))
    }
}

// MARK: - Reading fonts

/// Sizes of a number with its unit: `hero` for 下载 (figure 1's large reading), `large` for 上传
/// and the bottom metrics, `compact` for the ↓/↑ lines.
enum SpeedNumberSize: Hashable {
    case hero, large, compact
}

enum SpeedNumberRole: Hashable {
    case number, unit
}

/// Numbers: semibold, condensed and tabular (the design system's metric numerals). Units: medium,
/// about half the number. Both scale with Dynamic Type and are capped so a reading never runs off
/// a phone screen.
private struct SpeedNumberFont: ViewModifier {
    let size: SpeedNumberSize
    let role: SpeedNumberRole

    @ScaledMetric(relativeTo: .largeTitle) private var hero: CGFloat = 56
    @ScaledMetric(relativeTo: .largeTitle) private var heroUnit: CGFloat = 24
    @ScaledMetric(relativeTo: .title) private var large: CGFloat = 34
    @ScaledMetric(relativeTo: .title) private var largeUnit: CGFloat = 17
    @ScaledMetric(relativeTo: .body) private var compact: CGFloat = 17

    func body(content: Content) -> some View {
        content.font(font)
    }

    private var font: Font {
        switch (size, role) {
        case (.hero, .number): .system(size: min(hero, 76), weight: .semibold).width(.condensed).monospacedDigit()
        case (.hero, .unit): .system(size: min(heroUnit, 32), weight: .medium)
        case (.large, .number): .system(size: min(large, 48), weight: .semibold).width(.condensed).monospacedDigit()
        case (.large, .unit): .system(size: min(largeUnit, 24), weight: .medium)
        case (.compact, .number): .system(size: min(compact, 28), weight: .semibold).monospacedDigit()
        case (.compact, .unit): .system(size: min(compact, 28), weight: .medium)
        }
    }
}

extension View {
    func speedNumberFont(_ size: SpeedNumberSize, _ role: SpeedNumberRole) -> some View {
        modifier(SpeedNumberFont(size: size, role: role))
    }
}

extension SpeedNumberSize {
    /// Number to unit, on the baseline.
    var unitGap: CGFloat {
        switch self {
        case .hero: Space.xxs
        case .large: 3
        case .compact: 3
        }
    }
}

// MARK: - Spoken forms

enum SpeedSpoken {
    /// "19.6 兆比特每秒", "117 毫秒", "3%", or 「尚未测得」.
    static func value(_ text: String?, unit: String?) -> String {
        guard let text else { return "尚未测得" }
        switch unit {
        case "Mbps": return "\(text) 兆比特每秒"
        case "%": return "\(text)%"
        case .some(let unit): return "\(text) \(SpokenUnit.spoken(unit))"
        case .none: return text
        }
    }
}

// MARK: - Announcements

enum SpeedAnnouncer {
    /// Queued behind whatever VoiceOver is saying (polite), never interrupting it.
    @MainActor
    static func announcePolitely(_ text: String) {
        guard UIAccessibility.isVoiceOverRunning else { return }
        let message = NSAttributedString(string: text, attributes: [.accessibilitySpeechQueueAnnouncement: true])
        UIAccessibility.post(notification: .announcement, argument: message)
    }
}
