import SwiftUI

/// A live reading such as 「19.6 Mbps」 (SPEC10 figure 1 and §1 "Readings").
///
/// - A fixed layout of characters around the decimal point: while the reading is live the layout
///   only grows (`DigitSlotLayout`), so the decimal point and 「Mbps」 stay where they are even
///   when the speed swings between magnitudes. When the reading stops updating it settles to the
///   final value's own layout once.
/// - Monospaced digits: every digit slot has the width of 「0」.
/// - Only the characters that changed cross-fade, in 120 ms.
/// - nil shows 「–」 with the unit in place. The first value appears from a light blur together
///   with the chart's starting point (200 ms); when the next test clears it, it fades (160 ms).
///
/// One VoiceOver element whose value is the spoken reading; the container gives it a label.
struct DigitTicker: View {
    private let text: String?
    private let unit: String
    private let size: SpeedNumberSize
    private let isLive: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// The union of the layouts shown while live.
    @State private var stickyLayout: DigitSlotLayout?

    /// - Parameters:
    ///   - text: the formatted reading ("19.6"), or nil before the first sample.
    ///   - isLive: the reading is still updating (its phase is running).
    init(text: String?, unit: String, size: SpeedNumberSize = .hero, isLive: Bool = false) {
        self.text = text
        self.unit = unit
        self.size = size
        self.isLive = isLive
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: size.unitGap) {
            ZStack(alignment: .leading) {
                if let text {
                    let slots = layout(for: text)
                    digits(text, layout: slots)
                        .animation(reduceMotion ? nil : SpeedMotion.rescale, value: slots)
                        .transition(.asymmetric(insertion: .speedBlurFade(reduceMotion: reduceMotion), removal: .opacity))
                } else {
                    // Holds the width of a typical first reading ("19.6", "5.38"), so 「Mbps」 does
                    // not move when it arrives.
                    ZStack(alignment: .leading) {
                        Text(verbatim: "0.00")
                            .hidden()
                        Text(verbatim: "–")
                    }
                    .transition(.opacity)
                }
            }
            .speedNumberFont(size, .number)
            .foregroundStyle(CuvenColor.textPrimary)
            .animation(text == nil ? SpeedMotion.fadeOut : SpeedMotion.appear, value: text == nil)
            Text(verbatim: unit)
                .speedNumberFont(size, .unit)
                .foregroundStyle(CuvenColor.textSecondary)
                .lineLimit(1)
                .fixedSize()
        }
        .onChange(of: text, initial: true) { _, newText in
            remember(newText)
        }
        .onChange(of: isLive) { _, _ in
            remember(text)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityValue(Text(SpeedSpoken.value(text, unit: unit)))
    }

    /// The layout to draw `text` in: the sticky union while live, the text's own otherwise. Pure,
    /// so the first frame of a new value is already right; `remember` stores it afterwards.
    private func layout(for text: String) -> DigitSlotLayout {
        let own = DigitSlotLayout(text: text)
        guard isLive, let stickyLayout else { return own }
        return stickyLayout.union(own)
    }

    private func remember(_ newText: String?) {
        guard let newText else {
            stickyLayout = nil
            return
        }
        stickyLayout = layout(for: newText)
    }

    private func digits(_ text: String, layout: DigitSlotLayout) -> some View {
        HStack(spacing: 0) {
            ForEach(layout.cells(for: text)) { cell in
                DigitCellView(cell: cell)
            }
        }
        .lineLimit(1)
        .fixedSize()
    }
}

/// One slot: a hidden template keeps its width (a digit, or the point), the character on top
/// cross-fades when it changes.
private struct DigitCellView: View {
    let cell: DigitCell

    var body: some View {
        ZStack {
            Text(verbatim: cell.isPoint ? "." : "0")
                .hidden()
            if let character = cell.character {
                Text(verbatim: String(character))
                    .id(character)
                    .transition(.opacity)
            }
        }
        .animation(SpeedMotion.digit, value: cell.character)
    }
}

/// A bottom metric's value (SPEC10 §1 "Bottom metrics"): the unit holds its place from the start
/// (the number's space is reserved by `template`), 「–」 while unknown, and a ready value appears in
/// place from a 2 pt blur to sharp. Later changes cross-fade (120 ms). Reduce Motion: fades only.
struct BlurInValue: View {
    private let text: String?
    private let unit: String?
    private let size: SpeedNumberSize
    private let template: String

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// - Parameters:
    ///   - text: the formatted value, or nil while unknown (shown as 「–」, never as 0).
    ///   - template: the widest value expected; its width is reserved so the unit never moves.
    init(text: String?, unit: String?, size: SpeedNumberSize = .large, template: String = "00.0") {
        self.text = text
        self.unit = unit
        self.size = size
        self.template = template
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: size.unitGap) {
            ZStack(alignment: .leading) {
                Text(verbatim: template)
                    .hidden()
                if let text {
                    Text(verbatim: text)
                        .contentTransition(.opacity)
                        .transition(.asymmetric(insertion: .speedBlurFade(reduceMotion: reduceMotion), removal: .opacity))
                } else {
                    Text(verbatim: "–")
                        .transition(.opacity)
                }
            }
            .lineLimit(1)
            .fixedSize()
            .speedNumberFont(size, .number)
            .foregroundStyle(CuvenColor.textPrimary)
            // Appearing wins over the cross-fade (the inner modifier sets the transaction last).
            .animation(text == nil ? SpeedMotion.fadeOut : (reduceMotion ? SpeedMotion.reduced : SpeedMotion.blurIn),
                       value: text == nil)
            .animation(SpeedMotion.digit, value: text)
            if let unit {
                Text(verbatim: unit)
                    .speedNumberFont(size, .unit)
                    .foregroundStyle(CuvenColor.textSecondary)
                    .lineLimit(1)
                    .fixedSize()
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityValue(Text(SpeedSpoken.value(text, unit: unit)))
    }
}
