import SwiftUI

/// The comparison card of R1 and R2 (SPEC11 §3.4): a header with an icon tile, the title, 「v1 与
/// v2 · 同样 8 个用例」 and a delta capsule; two grey score cards with an arrow between them; a
/// segmented filter (全部 / 有变化 / v2 未通过); one row per case with its status pills, which
/// expands to the input and both outputs; and, when it can be enabled, two equal footer pills.
///
/// Motion: the score bars fill from 0 on the first appearance (`fill`, 500 ms) while the
/// percentages count with them; rows expand top-anchored with a rotating chevron and new content
/// clearing a 2 pt blur (`expand`, 260 ms), and collapse by fading first. Reduce Motion: bars and
/// numbers appear at their values, rows fade.
struct CompareCard: View {
    private let model: CompareCardModel
    private let symbol: String
    private let activateTitle: String?
    private let declineTitle: String
    private let activating: Bool
    private let onActivate: (() -> Void)?
    private let onDecline: (() -> Void)?

    @State private var filter = CompareCardModel.Filter.all
    @State private var expanded: [String: PanelDisclosureState] = [:]
    @State private var filled = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// - Parameters:
    ///   - activateTitle: the primary pill (「启用 v2」); nil hides the footer.
    ///   - activating: the primary pill shows progress and both pills are disabled.
    init(_ model: CompareCardModel, symbol: String = "flask", activateTitle: String? = nil,
         declineTitle: String = "暂不", activating: Bool = false,
         onActivate: (() -> Void)? = nil, onDecline: (() -> Void)? = nil) {
        self.model = model
        self.symbol = symbol
        self.activateTitle = activateTitle
        self.declineTitle = declineTitle
        self.activating = activating
        self.onActivate = onActivate
        self.onDecline = onDecline
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.m) {
            header
            scoreCards
            if !model.cases.isEmpty {
                PillSegmentedControl(
                    "用例筛选",
                    items: CompareCardModel.Filter.allCases.map { filter in
                        PanelPillItem(filter, title: model.title(filter), count: model.count(filter))
                    },
                    selection: $filter,
                    distribution: .leading
                )
                rows
            }
            if let activateTitle {
                footer(activateTitle)
            }
        }
        .padding(PanelMetrics.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelSurface(PanelRadius.cardShape)
        .onAppear {
            guard !filled else { return }
            if reduceMotion {
                filled = true
            } else {
                withAnimation(PanelMotion.fill) { filled = true }
            }
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(alignment: .top, spacing: Space.s) {
            Image(systemName: symbol)
                .font(.body.weight(.medium))
                .foregroundStyle(CuvenColor.panelText)
                .frame(width: PanelMetrics.headerTile, height: PanelMetrics.headerTile)
                .background(CuvenColor.panelCard, in: RoundedRectangle(cornerRadius: PanelRadius.headerTile, style: .continuous))
                .cuvenHairlineRing(RoundedRectangle(cornerRadius: PanelRadius.headerTile, style: .continuous),
                                   color: CuvenColor.panelHairline)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(model.title)
                    .font(.headline)
                    .foregroundStyle(CuvenColor.panelText)
                    .fixedSize(horizontal: false, vertical: true)
                Text(model.subtitle)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isHeader)
            if let delta = model.deltaPoints, let text = model.deltaText {
                Text(text)
                    .font(.subheadline.weight(.medium))
                    .monospacedDigit()
                    .foregroundStyle(delta > 0 ? CuvenColor.successText : delta < 0 ? CuvenColor.criticalText : CuvenColor.panelTextSecondary)
                    .padding(.horizontal, Space.s - 2)
                    .frame(minHeight: PanelMetrics.statusPillHeight)
                    .background(delta > 0 ? CuvenColor.successBG : delta < 0 ? CuvenColor.criticalBG : CuvenColor.panelInner,
                                in: Capsule())
                    .accessibilityLabel(model.spokenDelta ?? text)
            }
        }
    }

    // MARK: Score cards

    private var scoreCards: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: Space.xs) {
                scoreCard(model.live, bar: CuvenColor.panelScoreLive)
                if let candidate = model.candidate {
                    arrow
                    scoreCard(candidate, bar: CuvenColor.panelScoreCandidate)
                }
            }
            VStack(spacing: Space.xs) {
                scoreCard(model.live, bar: CuvenColor.panelScoreLive)
                if let candidate = model.candidate {
                    arrow.rotationEffect(.degrees(90))
                    scoreCard(candidate, bar: CuvenColor.panelScoreCandidate)
                }
            }
        }
    }

    private var arrow: some View {
        Image(systemName: "arrow.right")
            .font(.footnote.weight(.semibold))
            .foregroundStyle(CuvenColor.panelTextTertiary)
            .accessibilityHidden(true)
    }

    private func scoreCard(_ column: CompareCardModel.Column, bar: Color) -> some View {
        let shown = filled ? column.fraction : 0
        return VStack(alignment: .leading, spacing: Space.xxs) {
            Text(column.label)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .lineLimit(1)
            PanelCountingPercent(value: Double(column.percent) * (filled ? 1 : 0))
                .font(.title.weight(.medium))
                .foregroundStyle(CuvenColor.panelText)
                .padding(.top, Space.xxs)
            Text(column.summary)
                .font(.footnote)
                .monospacedDigit()
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    Capsule().fill(CuvenColor.panelTrack)
                    Capsule().fill(bar)
                        .frame(width: proxy.size.width * CGFloat(shown))
                }
            }
            .frame(height: PanelMetrics.scoreBar)
            .padding(.top, Space.xs)
        }
        .padding(Space.m)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelInset()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(column.spoken)
    }

    // MARK: Rows

    private var rows: some View {
        // Identified by their place in the full list, so a row keeps its state (and its motion)
        // across filters.
        let cases = Array(model.cases.enumerated()).filter { model.matches($0.element, filter) }
        return VStack(alignment: .leading, spacing: 0) {
            ForEach(cases, id: \.offset) { index, item in
                if index != cases.first?.offset {
                    PanelDivider()
                }
                caseRow(item, key: "\(index)")
            }
            if cases.isEmpty {
                Text("没有符合条件的用例")
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight)
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: filter)
    }

    private func caseRow(_ item: CompareCardModel.Case, key: String) -> some View {
        let state = expanded[key] ?? PanelDisclosureState()
        let binding = Binding(get: { expanded[key] ?? PanelDisclosureState() }, set: { expanded[key] = $0 })
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                PanelDisclosure.toggle(binding, reduceMotion: reduceMotion)
            } label: {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: Space.s) {
                        caseTitle(item)
                        pills(item)
                        PanelDisclosureChevron(expanded: state.expanded)
                    }
                    HStack(alignment: .center, spacing: Space.s) {
                        VStack(alignment: .leading, spacing: Space.xs) {
                            caseTitle(item)
                            pills(item)
                        }
                        PanelDisclosureChevron(expanded: state.expanded)
                    }
                }
                .padding(.vertical, Space.s)
                .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(PanelRowButtonStyle())
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(spoken(item))
            .accessibilityValue(state.expanded ? "已展开" : "已收起")
            .accessibilityAddTraits(.isButton)

            if state.expanded {
                caseDetail(item)
                    .padding(.bottom, Space.s)
                    .panelDisclosureContent(state, reduceMotion: reduceMotion)
            }
        }
        .clipped()
    }

    private func caseTitle(_ item: CompareCardModel.Case) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(item.name)
                .font(.body)
                .foregroundStyle(CuvenColor.panelText)
                .fixedSize(horizontal: false, vertical: true)
            switch item.change {
            case .fixed:
                Text("v\(model.candidate?.version ?? model.live.version) 已修复")
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.successText)
            case .regressed:
                Text("v\(model.candidate?.version ?? model.live.version) 退步")
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.criticalText)
            case .unchangedPass, .unchangedFail:
                EmptyView()
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func pills(_ item: CompareCardModel.Case) -> some View {
        HStack(spacing: Space.xs) {
            PanelStatusPill.result(item.live.pass)
            if let candidate = item.candidate {
                arrow
                PanelStatusPill.result(candidate.pass)
            }
        }
        .fixedSize()
    }

    private func caseDetail(_ item: CompareCardModel.Case) -> some View {
        VStack(alignment: .leading, spacing: Space.s) {
            if !item.input.isEmpty {
                (Text("输入 ").fontWeight(.semibold) + Text(item.input))
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: Space.s) {
                    outputCard(version: model.live.version, result: item.live)
                    if let candidate = item.candidate, let version = model.candidate?.version {
                        outputCard(version: version, result: candidate)
                    }
                }
                VStack(spacing: Space.s) {
                    outputCard(version: model.live.version, result: item.live)
                    if let candidate = item.candidate, let version = model.candidate?.version {
                        outputCard(version: version, result: candidate)
                    }
                }
            }
        }
    }

    private func outputCard(version: Int, result: CompareCardModel.Result) -> some View {
        VStack(alignment: .leading, spacing: Space.s) {
            HStack(alignment: .center, spacing: Space.xs) {
                Text(verbatim: "v\(version)")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(CuvenColor.panelText)
                Spacer(minLength: Space.xs)
                Text(CompareCardModel.score(result.score))
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                PanelStatusPill.result(result.pass)
            }
            Text(result.output)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelText)
                .fixedSize(horizontal: false, vertical: true)
                // This device only, 10 minutes (DESIGN13 H4); no text selection.
                .localCopyMenu(result.output)
        }
        .padding(Space.m)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .panelInset()
        .accessibilityElement(children: .combine)
    }

    private func spoken(_ item: CompareCardModel.Case) -> String {
        var parts = [item.name, "v\(model.live.version) \(item.live.pass ? "通过" : "未通过")"]
        if let candidate = item.candidate, let version = model.candidate?.version {
            parts.append("v\(version) \(candidate.pass ? "通过" : "未通过")")
        }
        switch item.change {
        case .fixed: parts.append("已修复")
        case .regressed: parts.append("退步")
        default: break
        }
        if item.required { parts.append("必需用例") }
        return parts.joined(separator: "，")
    }

    // MARK: Footer (ST6)

    private func footer(_ title: String) -> some View {
        VStack(alignment: .leading, spacing: Space.s) {
            if let reason = model.blocking.first {
                Label {
                    Text(reason)
                } icon: {
                    Image(systemName: "exclamationmark.circle")
                }
                .font(.footnote)
                .foregroundStyle(CuvenColor.criticalText)
                .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: Space.s) {
                Button {
                    onDecline?()
                } label: {
                    Text(declineTitle)
                }
                .buttonStyle(PanelButtonStyle(kind: .grey, height: PanelMetrics.largePillHeight, fullWidth: true))
                Button {
                    onActivate?()
                } label: {
                    if activating {
                        ProgressView()
                            .tint(CuvenColor.panelOnPrimary)
                    } else {
                        Text(title)
                    }
                }
                .buttonStyle(PanelButtonStyle(kind: .primary, height: PanelMetrics.largePillHeight, fullWidth: true))
                .disabled(!model.blocking.isEmpty || activating)
                .accessibilityHint(model.blocking.first ?? "")
            }
            .disabled(activating)
        }
        .padding(.top, Space.xxs)
    }
}
