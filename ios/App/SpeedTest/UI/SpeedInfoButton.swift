import SwiftUI

/// The ⓘ next to 下载, 上传, 延迟, 抖动, 丢包 and 丢包测量 (SPEC10 §1 "ⓘ buttons"): a short
/// explanation in a popover, a popover on iPhone too.
struct SpeedInfoButton: View {
    private let topic: SpeedInfoTopic

    @State private var presented = false

    init(_ topic: SpeedInfoTopic) {
        self.topic = topic
    }

    var body: some View {
        Button {
            presented = true
        } label: {
            Image(systemName: "info.circle")
                .font(.body)
                .imageScale(.medium)
                .foregroundStyle(CuvenColor.textTertiary)
                // A 44 pt hit area that adds no layout.
                .padding(Space.s)
                .contentShape(Rectangle())
                .padding(-Space.s)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(verbatim: "\(topic.title)说明"))
        .popover(isPresented: $presented) {
            SpeedInfoContent(topic: topic)
                .presentationCompactAdaptation(.popover)
        }
    }
}

private struct SpeedInfoContent: View {
    let topic: SpeedInfoTopic

    @ScaledMetric(relativeTo: .body) private var width: CGFloat = 300

    var body: some View {
        ViewThatFits(in: .vertical) {
            content
            ScrollView { content }
        }
        .frame(width: min(width, 420))
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            Text(topic.title)
                .font(.headline)
                .foregroundStyle(CuvenColor.textPrimary)
                .accessibilityAddTraits(.isHeader)
            Text(topic.body)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Space.m)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A section title with its ⓘ (figure 1's 「下载 ⓘ」, figure 2's 「丢包测量 ⓘ」): the title in the
/// card title style, a header for VoiceOver; the ⓘ centered on its first line.
struct SpeedSectionTitle: View {
    private let title: String
    private let topic: SpeedInfoTopic

    init(_ title: String, topic: SpeedInfoTopic) {
        self.title = title
        self.topic = topic
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
            Text(verbatim: title)
                .cuvenFont(.cardTitle)
                .foregroundStyle(CuvenColor.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            SpeedInfoButton(topic)
                .cuvenCenterOnFirstLine(of: .title3)
        }
    }
}
