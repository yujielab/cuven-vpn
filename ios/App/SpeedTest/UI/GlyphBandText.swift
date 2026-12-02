import SwiftUI

/// Text that softens glyph by glyph in front of the slider's knob (SPEC10 §1, figure 3): far
/// from the knob a glyph is sharp; within 24 pt of the knob's front its blur grows to 4 pt and its
/// opacity falls with it, so 「滑动以启动」 disappears as the knob passes and comes back along the
/// same path when the finger drags back.
///
/// `front` is the knob's front edge measured from this text's leading edge, `travelled` how far
/// the knob has moved from rest; both are animatable, so the band follows the knob's spring when
/// it glides home or settles at the end, frame by frame.
///
/// iOS 18+: one `Text` drawn by a `TextRenderer`, per glyph, with no extra views. iOS 17: one
/// view per character in a wrapping layout, each with an animatable band modifier.
///
/// Reduce Motion: the same band, faded without blur; it still follows the finger.
struct GlyphBandText: View {
    private let text: String
    private let front: CGFloat
    private let travelled: CGFloat

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(_ text: String, front: CGFloat, travelled: CGFloat) {
        self.text = text
        self.front = front
        self.travelled = travelled
    }

    var body: some View {
        if #available(iOS 18.0, *) {
            Text(verbatim: text)
                .textRenderer(GlyphBandRenderer(front: front, travelled: travelled, blurs: !reduceMotion))
                .fixedSize(horizontal: false, vertical: true)
        } else {
            GlyphBandFallback(text: text, front: front, travelled: travelled, blurs: !reduceMotion)
        }
    }
}

// MARK: - iOS 18: TextRenderer

@available(iOS 18.0, *)
private struct GlyphBandRenderer: TextRenderer {
    var front: CGFloat
    var travelled: CGFloat
    let blurs: Bool

    var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(front, travelled) }
        set {
            front = newValue.first
            travelled = newValue.second
        }
    }

    /// Room for the blur around the glyphs, so it is not clipped at the text's bounds.
    var displayPadding: EdgeInsets {
        let pad = SlideGeometry.maxBlur * 2
        return EdgeInsets(top: pad, leading: pad, bottom: pad, trailing: pad)
    }

    func draw(layout: Text.Layout, in context: inout GraphicsContext) {
        for line in layout {
            for run in line {
                for glyph in run {
                    let bounds = glyph.typographicBounds.rect
                    let effect = SlideGeometry.glyphEffect(glyphMidX: bounds.midX, knobFront: front, knobOffset: travelled)
                    if effect == .sharp {
                        context.draw(glyph)
                        continue
                    }
                    guard effect.opacity > 0.001 else { continue }
                    var copy = context
                    copy.opacity = effect.opacity
                    if blurs, effect.blur > 0.01 {
                        copy.addFilter(.blur(radius: effect.blur))
                    }
                    copy.draw(glyph)
                }
            }
        }
    }
}

// MARK: - iOS 17: one view per character

/// The text's own coordinate space: glyph positions are measured from its leading edge.
private let glyphBandSpace = "cuven.glyphBand"

private struct GlyphBandFallback: View {
    let text: String
    let front: CGFloat
    let travelled: CGFloat
    let blurs: Bool

    var body: some View {
        let glyphs = Array(text)
        GlyphFlow(breaks: GlyphBreaks.opportunities(in: glyphs)) {
            ForEach(glyphs.indices, id: \.self) { index in
                Text(verbatim: String(glyphs[index]))
                    .modifier(GlyphBandEffect(front: front, travelled: travelled, blurs: blurs))
            }
        }
        .coordinateSpace(.named(glyphBandSpace))
    }
}

/// Blur and opacity of one glyph from its own position in the text, recomputed every frame while
/// the knob animates (the modifier is Animatable, the glyph's frame comes from `visualEffect`).
private struct GlyphBandEffect: ViewModifier, Animatable {
    var front: CGFloat
    var travelled: CGFloat
    let blurs: Bool

    var animatableData: AnimatablePair<CGFloat, CGFloat> {
        get { AnimatablePair(front, travelled) }
        set {
            front = newValue.first
            travelled = newValue.second
        }
    }

    func body(content: Content) -> some View {
        let front = front
        let travelled = travelled
        let blurs = blurs
        let space = glyphBandSpace
        return content.visualEffect { effect, proxy in
            let midX = proxy.frame(in: .named(space)).midX
            let band = SlideGeometry.glyphEffect(glyphMidX: midX, knobFront: front, knobOffset: travelled)
            return effect
                .blur(radius: blurs ? band.blur : 0)
                .opacity(band.opacity)
        }
    }
}

/// Glyphs left to right, wrapping whole words (and between CJK characters) at accessibility
/// sizes instead of clipping.
private struct GlyphFlow: SwiftUI.Layout {
    let breaks: [Bool]

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrangement(width: proposal.width, subviews: subviews).size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let frames = arrangement(width: bounds.width, subviews: subviews).frames
        for (subview, frame) in zip(subviews, frames) {
            subview.place(at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                          anchor: .topLeading,
                          proposal: ProposedViewSize(width: frame.width, height: frame.height))
        }
    }

    private func arrangement(width: CGFloat?, subviews: Subviews) -> (frames: [CGRect], size: CGSize) {
        let sizes = subviews.map { $0.sizeThatFits(.unspecified) }
        return GlyphFlowArrangement.arrange(sizes: sizes, breaks: breaks, width: width)
    }
}
