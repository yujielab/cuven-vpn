import SwiftUI

/// 下载 or 上传 (SPEC10 figure 1): the title with its ⓘ, the reading with 「Mbps」 and the live
/// curve under it. The reading and the curve's starting point appear in the same update with the
/// same 200 ms, so they arrive together; when upload takes over, the download panel keeps its
/// final reading and curve while the upload curve starts from its own origin.
struct SpeedDirectionPanel: View {
    enum Direction: Hashable {
        case download, upload

        var title: String { self == .download ? "下载" : "上传" }
        var topic: SpeedInfoTopic { self == .download ? .download : .upload }
        var tint: Color { self == .download ? CuvenColor.speedDownload : CuvenColor.speedUpload }
        /// Figure 1 gives 下载 the large reading and 上传 the smaller one.
        var readingSize: SpeedNumberSize { self == .download ? .hero : .large }
    }

    private let direction: Direction
    private let result: SpeedDirectionResult
    private let isLive: Bool
    private let formatMbps: (Double) -> String

    /// - Parameters:
    ///   - isLive: the engine is in this direction's phase (the reading still updates).
    ///   - formatMbps: the engine's formatter at the call site; `SpeedTestUIFormat` by default.
    init(_ direction: Direction, result: SpeedDirectionResult, isLive: Bool,
         formatMbps: @escaping (Double) -> String = SpeedTestUIFormat.mbps) {
        self.direction = direction
        self.result = result
        self.isLive = isLive
        self.formatMbps = formatMbps
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            SpeedSectionTitle(direction.title, topic: direction.topic)
            DigitTicker(text: result.reading.map(formatMbps), unit: "Mbps", size: direction.readingSize, isLive: isLive)
                .accessibilityLabel(Text(verbatim: direction.title))
                .accessibilityAddTraits(isLive ? .updatesFrequently : [])
            LiveSpeedChart(result: result, tint: direction.tint, fillTop: direction == .download ? 0.55 : 0.50,
                           isLive: isLive)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
