import SwiftUI

/// The rows, groups and columns of a permission matrix.
struct PermissionMatrixModel {
    struct Column: Identifiable {
        let id: String
        /// The short header (「标准」「智能」「高安全」).
        let title: String
        /// What VoiceOver reads (「智能模式」).
        let spokenTitle: String

        init(_ id: String, title: String, spokenTitle: String? = nil) {
            self.id = id
            self.title = title
            self.spokenTitle = spokenTitle ?? title
        }
    }

    struct Row: Identifiable {
        let id: String
        let title: String
        var subtitle: String?
        /// Cells by column id; a missing cell does not apply.
        var cells: [String: MatrixCellState]

        func cell(_ column: String) -> MatrixCellState { cells[column] ?? .unavailable }
    }

    struct Group: Identifiable {
        let id: String
        let title: String
        var rows: [Row]
    }

    var columns: [Column]
    var groups: [Group]

    var rows: [Row] { groups.flatMap(\.rows) }

    func cells(column: String) -> [MatrixCellState] {
        rows.map { $0.cell(column) }
    }

    func cells(group: Group, column: String) -> [MatrixCellState] {
        group.rows.map { $0.cell(column) }
    }

    /// The changed-dot key of a cell.
    static func key(row: String, column: String) -> String { row + "|" + column }
}

/// The permission matrix of R4: a header, column headers with 「n / m」 and a tri-state column
/// checkbox, grey group rows (no zebra, SD3), rows with wrapping titles and 44 pt cells holding 22 pt
/// boxes (blue ✓, grey enforced ✓, –, empty), full-width hairlines and an amber dot that pops in
/// on modified cells. Without `onToggle` it is read-only (诊断与安全 › 安全组件). At accessibility
/// text sizes a column picker over one column replaces the grid (VISUAL11 SD4).
struct PermissionMatrix: View {
    private let title: String
    private let subtitle: String?
    private let model: PermissionMatrixModel
    private let changed: Set<String>
    private let showsLegend: Bool
    private let onToggle: ((_ row: String, _ column: String) -> Void)?
    private let onToggleColumn: ((_ column: String) -> Void)?
    private let onSelectRow: ((_ row: String) -> Void)?

    @State private var focusedColumn: String = ""
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .footnote) private var columnWidth: CGFloat = 64

    init(_ title: String, subtitle: String? = nil, model: PermissionMatrixModel, changed: Set<String> = [],
         showsLegend: Bool = true,
         onToggle: ((_ row: String, _ column: String) -> Void)? = nil,
         onToggleColumn: ((_ column: String) -> Void)? = nil,
         onSelectRow: ((_ row: String) -> Void)? = nil) {
        self.title = title
        self.subtitle = subtitle
        self.model = model
        self.changed = changed
        self.showsLegend = showsLegend
        self.onToggle = onToggle
        self.onToggleColumn = onToggleColumn
        self.onSelectRow = onSelectRow
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
                .padding(PanelMetrics.cardPadding)
            if dynamicTypeSize.isAccessibilitySize {
                singleColumn
            } else {
                grid
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelSurface(PanelRadius.cardShape)
    }

    // MARK: Header

    private var header: some View {
        VStack(alignment: .leading, spacing: Space.xxs) {
            Text(title)
                .font(.headline)
                .foregroundStyle(CuvenColor.panelText)
                .accessibilityAddTraits(.isHeader)
            if let subtitle {
                Text(subtitle)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if showsLegend {
                legend
                    .padding(.top, Space.xs)
            }
        }
    }

    private var legend: some View {
        PanelFlowLayout(spacing: Space.m, lineSpacing: Space.xxs) {
            legendItem(.locked, "已强制")
            legendItem(.on, "已开启")
            legendItem(.off, "未开启")
        }
        .accessibilityElement(children: .combine)
    }

    private func legendItem(_ mark: PanelCheckbox.Mark, _ text: String) -> some View {
        HStack(spacing: Space.xxs) {
            PanelCheckbox(mark)
                .scaleEffect(0.6)
                .frame(width: 14, height: 14)
            Text(text)
                .font(.caption)
                .foregroundStyle(CuvenColor.panelTextSecondary)
        }
    }

    // MARK: Grid

    private var grid: some View {
        VStack(alignment: .leading, spacing: 0) {
            PanelDivider()
            columnHeaders
            PanelDivider()
            ForEach(model.groups) { group in
                groupRow(group)
                PanelDivider()
                ForEach(group.rows) { row in
                    matrixRow(row)
                    PanelDivider()
                }
            }
        }
    }

    private var columnHeaders: some View {
        HStack(alignment: .bottom, spacing: 0) {
            Text("项目")
                .font(.footnote)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityHidden(true)
            ForEach(model.columns) { column in
                let cells = model.cells(column: column.id)
                let count = MatrixMath.count(cells)
                VStack(spacing: 2) {
                    Text(column.title)
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(CuvenColor.panelText)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Text(verbatim: "\(count.on)/\(count.total)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .contentTransition(.opacity)
                        .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: count.on)
                    checkbox(PanelCheckbox(MatrixMath.triState(cells), locked: MatrixMath.isLocked(cells))) {
                        onToggleColumn?(column.id)
                    }
                    .disabled(onToggleColumn == nil || MatrixMath.isLocked(cells))
                }
                .frame(width: columnWidth)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(column.spokenTitle)
                .accessibilityValue("\(count.total) 项中 \(count.on) 项开启")
            }
        }
        .padding(.leading, PanelMetrics.cardPadding)
        .padding(.trailing, Space.xs)
        .padding(.vertical, Space.s)
    }

    private func groupRow(_ group: PermissionMatrixModel.Group) -> some View {
        HStack(spacing: 0) {
            Text(group.title)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityAddTraits(.isHeader)
            ForEach(model.columns) { column in
                let cells = model.cells(group: group, column: column.id)
                checkbox(PanelCheckbox(MatrixMath.triState(cells), locked: MatrixMath.isLocked(cells))) {}
                    .disabled(true)
                    .frame(width: columnWidth)
                    .accessibilityHidden(true)
            }
        }
        .padding(.leading, PanelMetrics.cardPadding)
        .padding(.trailing, Space.xs)
        .frame(minHeight: 40)
        .background(CuvenColor.panelInner)
    }

    private func matrixRow(_ row: PermissionMatrixModel.Row) -> some View {
        HStack(alignment: .center, spacing: 0) {
            rowTitle(row)
            ForEach(model.columns) { column in
                cell(row: row, column: column)
                    .frame(width: columnWidth)
            }
        }
        .padding(.leading, PanelMetrics.cardPadding)
        .padding(.trailing, Space.xs)
        .frame(minHeight: PanelMetrics.rowMinHeight)
    }

    @ViewBuilder
    private func rowTitle(_ row: PermissionMatrixModel.Row) -> some View {
        let label = VStack(alignment: .leading, spacing: 2) {
            Text(row.title)
                .font(.body)
                .foregroundStyle(CuvenColor.panelText)
                .fixedSize(horizontal: false, vertical: true)
            if let subtitle = row.subtitle {
                Text(subtitle)
                    .font(.footnote)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, Space.s)
        .padding(.trailing, Space.xs)
        .frame(maxWidth: .infinity, alignment: .leading)
        if let onSelectRow {
            Button {
                onSelectRow(row.id)
            } label: {
                label.contentShape(Rectangle())
            }
            .buttonStyle(PanelRowButtonStyle())
            .accessibilityHint("查看详情")
        } else {
            label
        }
    }

    private func cell(row: PermissionMatrixModel.Row, column: PermissionMatrixModel.Column) -> some View {
        let state = row.cell(column.id)
        let key = PermissionMatrixModel.key(row: row.id, column: column.id)
        return Group {
            if state.applies {
                checkbox(PanelCheckbox(state)) {
                    onToggle?(row.id, column.id)
                }
                .disabled(onToggle == nil || !state.isEditable)
                .overlay(alignment: .center) {
                    PanelChangedDot(visible: changed.contains(key))
                        .offset(x: PanelMetrics.checkbox / 2, y: -PanelMetrics.checkbox / 2)
                }
            } else {
                Color.clear.frame(width: PanelMetrics.checkbox, height: PanelMetrics.checkbox)
            }
        }
        .frame(minWidth: PanelMetrics.minTapTarget, minHeight: PanelMetrics.minTapTarget)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(column.spokenTitle)，\(row.title)")
        .accessibilityValue(spoken(state) + (changed.contains(key) ? "，未保存" : ""))
        .accessibilityAddTraits(onToggle != nil && state.isEditable ? .isButton : [])
        .accessibilityAction {
            if state.isEditable { onToggle?(row.id, column.id) }
        }
    }

    private func checkbox(_ box: PanelCheckbox, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            box
                .frame(width: PanelMetrics.minTapTarget, height: PanelMetrics.minTapTarget)
                .contentShape(Rectangle())
        }
        .buttonStyle(PanelPressStyle())
    }

    private func spoken(_ state: MatrixCellState) -> String {
        switch state {
        case .on: "已开启"
        case .off: "未开启"
        case .locked: "已强制"
        case .unavailable: "不适用"
        }
    }

    // MARK: Accessibility sizes

    private var selectedColumn: String {
        model.columns.contains(where: { $0.id == focusedColumn }) ? focusedColumn : (model.columns.first?.id ?? "")
    }

    private var singleColumn: some View {
        VStack(alignment: .leading, spacing: 0) {
            PillSegmentedControl(
                "模式",
                items: model.columns.map { PanelPillItem($0.id, title: $0.spokenTitle) },
                selection: Binding(get: { selectedColumn }, set: { focusedColumn = $0 })
            )
            .padding(.horizontal, PanelMetrics.cardPadding)
            .padding(.bottom, Space.s)
            PanelDivider()
            ForEach(model.groups) { group in
                Text(group.title)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .padding(.horizontal, PanelMetrics.cardPadding)
                    .padding(.vertical, Space.s)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(CuvenColor.panelInner)
                    .accessibilityAddTraits(.isHeader)
                ForEach(group.rows) { row in
                    if let column = model.columns.first(where: { $0.id == selectedColumn }) {
                        HStack(spacing: Space.s) {
                            rowTitle(row)
                            cell(row: row, column: column)
                        }
                        .padding(.horizontal, PanelMetrics.cardPadding)
                        PanelDivider()
                    }
                }
            }
        }
    }
}
