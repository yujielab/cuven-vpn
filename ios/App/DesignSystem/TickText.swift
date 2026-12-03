import SwiftUI

/// A changing number such as the uptime or a live rate (VISUAL11 `tick`, C14): monospaced digits in
/// fixed slots, and only the characters that changed cross-fade in 120 ms; the others, and any
/// words around the number, stay still. No rolling. Fonts and colours come from the environment.
struct TickText: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        HStack(spacing: 0) {
            ForEach(Array(text.enumerated()), id: \.offset) { _, character in
                ZStack {
                    if character.isNumber {
                        Text(verbatim: "0").hidden()
                    }
                    Text(verbatim: String(character))
                        .id(character)
                        .transition(.opacity)
                }
                .animation(PanelMotion.tick, value: character)
            }
        }
        .monospacedDigit()
        .fixedSize()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: text))
    }
}

/// A one-line live value: `TickText` while it fits, else the plain text, which may scale down to
/// 80 % and cross-fades as a whole.
struct TickValue: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            TickText(text)
            Text(text)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .contentTransition(.opacity)
                .animation(PanelMotion.tick, value: text)
        }
    }
}
