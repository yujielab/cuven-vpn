import SwiftUI

/// One of 延迟, 抖动 and 丢包 under the curves (SPEC10 figure 1, bottom): the title with its ⓘ,
/// the value with its unit, then the loaded values on 「↓」 (orange, while downloading) and 「↑」
/// (purple, while uploading) lines. Titles and units hold their places from the start; values
/// blur in where they belong (`BlurInValue`) and stay 「–」 while unknown.
struct MetricColumn: View {
    /// The ↓ and ↑ values; nil hides both lines (丢包 has none).
    struct Loaded: Equatable {
        var down: String?
        var up: String?
    }

    private let title: String
    private let topic: SpeedInfoTopic
    private let value: String?
    private let unit: String
    private let loaded: Loaded?
    private let template: String

    init(title: String, topic: SpeedInfoTopic, value: String?, unit: String, loaded: Loaded? = nil,
         template: String = "00.0") {
        self.title = title
        self.topic = topic
        self.value = value
        self.unit = unit
        self.loaded = loaded
        self.template = template
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            SpeedSectionTitle(title, topic: topic)
            VStack(alignment: .leading, spacing: Space.xxs) {
                ViewThatFits(in: .horizontal) {
                    BlurInValue(text: value, unit: unit, size: .large, template: template)
                    BlurInValue(text: value, unit: unit, size: .compact, template: template)
                }
                if let loaded {
                    loadedLine(arrow: "arrow.down", tint: CuvenColor.speedDownload, text: loaded.down)
                    loadedLine(arrow: "arrow.up", tint: CuvenColor.speedUpload, text: loaded.up)
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text(verbatim: title))
            .accessibilityValue(Text(verbatim: spokenValue))
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    private func loadedLine(arrow: String, tint: Color, text: String?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.xxs) {
            Image(systemName: arrow)
                .font(.body.weight(.semibold))
                .imageScale(.small)
                .foregroundStyle(tint)
            BlurInValue(text: text, unit: unit, size: .compact, template: "000")
        }
    }

    private var spokenValue: String {
        var parts = [SpeedSpoken.value(value, unit: unit)]
        if let loaded {
            parts.append("下载时 \(SpeedSpoken.value(loaded.down, unit: unit))")
            parts.append("上传时 \(SpeedSpoken.value(loaded.up, unit: unit))")
        }
        return parts.joined(separator: "，")
    }
}

/// 延迟, 抖动 and 丢包 side by side, or stacked at accessibility text sizes. Values are formatted
/// with `formatMilliseconds` (the engine's formatter at the call site; `SpeedTestUIFormat` by
/// default).
struct SpeedMetricsRow: View {
    private let snapshot: SpeedTestSnapshot
    private let formatMilliseconds: (Double) -> String

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    init(snapshot: SpeedTestSnapshot, formatMilliseconds: @escaping (Double) -> String = SpeedTestUIFormat.milliseconds) {
        self.snapshot = snapshot
        self.formatMilliseconds = formatMilliseconds
    }

    var body: some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.l))
            : AnyLayout(HStackLayout(alignment: .top, spacing: Space.m))
        layout {
            MetricColumn(title: "延迟", topic: .latency,
                         value: snapshot.latencyMs.map(formatMilliseconds), unit: "ms",
                         loaded: MetricColumn.Loaded(down: snapshot.download.loadedLatencyMs.map(formatMilliseconds),
                                                     up: snapshot.upload.loadedLatencyMs.map(formatMilliseconds)))
            MetricColumn(title: "抖动", topic: .jitter,
                         value: snapshot.jitterMs.map(formatMilliseconds), unit: "ms",
                         loaded: MetricColumn.Loaded(down: snapshot.download.loadedJitterMs.map(formatMilliseconds),
                                                     up: snapshot.upload.loadedJitterMs.map(formatMilliseconds)))
            MetricColumn(title: "丢包", topic: .packetLoss(target: snapshot.packetLoss.target),
                         value: snapshot.packetLoss.lossRatio.map(LossBarGeometry.percentNumber), unit: "%")
        }
    }
}
