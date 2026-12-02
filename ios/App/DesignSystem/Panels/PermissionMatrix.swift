import SwiftUI

/// The permission matrix of R4: a header, column headers with 「n / m」 and a tri-state column
/// checkbox, grey group rows (no zebra, SD3), rows with wrapping titles and 44 pt cells holding 22 pt
/// boxes (blue ✓, grey enforced ✓, –, empty), full-width hairlines and an amber dot that pops in
/// on modified cells.
///
/// Without `onToggle` and `onToggleColumn` it is read-only (诊断与安全 › 安全组件): every mark is
/// drawn at full strength as a plain mark, not a disabled control, and the column and group
/// boxes, which would only bulk-edit, are left out (「n / m」 stays). With `onSelectRow` each row is
/// then one button, title and cells, with a trailing chevron.
///
/// When the title column would get narrower than about five glyphs of body text (accessibility
/// sizes, or large text on a narrow phone), a mode picker over one column replaces the grid
/// (VISUAL11 SD4), so titles never wrap a glyph or two per line.
struct PermissionMatrix: View {
    private let title: String
    private let subtitle: String?
    private let model: PermissionMatrixModel
    private let changed: Set<String>
    private let showsLegend: Bool
    /// The column the current configuration uses: its header is emphasized and the single-column
    /// layout opens on it.
    private let currentColumn: String?
    private let onToggle: ((_ row: String, _ column: String) -> Void)?
    private let onToggleColumn: ((_ column: String) -> Void)?
    private let onSelectRow: ((_ row: String) -> Void)?

    @State private var focusedColumn: String = ""
    @State private var width: CGFloat = 0
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .footnote) private var scaledColumnWidth: CGFloat = 64
    /// The narrowest title column the grid accepts: about five glyphs of body text.
    @ScaledMetric(relativeTo: .body) private var minTitleWidth: CGFloat = 80
    @ScaledMetric(relativeTo: .footnote) private var chevronSize: CGFloat = 13

    init(_ title: String, subtitle: String? = nil, model: PermissionMatrixModel, changed: Set<String> = [],
         showsLegend: Bool = true, currentColumn: String? = nil,
         onToggle: ((_ row: String, _ column: String) -> Void)? = nil,
         onToggleColumn: ((_ column: String) -> Void)? = nil,
         onSelectRow: ((_ row: String) -> Void)? = nil) {
        self.title = title
        self.subtitle = subtitle
        self.model = model
        self.changed = changed
        self.showsLegend = showsLegend
        self.currentColumn = currentColumn
        self.onToggle = onToggle
        self.onToggleColumn = onToggleColumn
        self.onSelectRow = onSelectRow
    }

    private var isReadOnly: Bool { onToggle == nil && onToggleColumn == nil }
    /// Read-only rows that push a detail: one button per row, with a chevron.
    private var showsDisclosure: Bool { isReadOnly && onSelectRow != nil }
    /// A column holds its short title (「高安全」) and a 44 pt cell; more only wastes the title's room.
    private var columnWidth: CGFloat { min(scaledColumnWidth, 76) }
    private var disclosureWidth: CGFloat { showsDisclosure ? chevronSize + Space.xxs : 0 }
    private static let leadingInset = PanelMetrics.cardPadding
    private static let trailingInset = Space.xs

    /// The grid while its title column keeps `minTitleWidth`; one column otherwise.
    private var usesSingleColumn: Bool {
        if dynamicTypeSize.isAccessibilitySize { return true }
        guard width > 0 else { return false }
        let titleWidth = width - Self.leadingInset - Self.trailingInset - disclosureWidth
            - columnWidth * CGFloat(model.columns.count)
        return titleWidth < minTitleWidth
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
                .padding(PanelMetrics.cardPadding)
            if usesSingleColumn {
                singleColumn
            } else {
                grid
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { value in
            width = value
        }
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
                    matrixRow(row, columns: model.columns)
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
                let isCurrent = currentColumn == nil || column.id == currentColumn
                VStack(spacing: 2) {
                    Text(column.title)
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(isCurrent ? CuvenColor.panelText : CuvenColor.panelTextSecondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Text(verbatim: "\(count.on)/\(count.total)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .contentTransition(.opacity)
                        .animation(PanelMotion.adaptive(PanelMotion.tick, reduceMotion), value: count.on)
                    // The column box bulk-edits; a read-only matrix has nothing to edit.
                    if !isReadOnly {
                        checkbox(PanelCheckbox(MatrixMath.triState(cells), locked: MatrixMath.isLocked(cells))) {
                            onToggleColumn?(column.id)
                        }
                        .disabled(onToggleColumn == nil || MatrixMath.isLocked(cells))
                    }
                }
                .frame(width: columnWidth)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(column.spokenTitle + (currentColumn == column.id ? "，当前" : ""))
                .accessibilityValue("\(count.total) 项中 \(count.on) 项开启")
            }
            disclosureSpacer
        }
        .padding(.leading, Self.leadingInset)
        .padding(.trailing, Self.trailingInset)
        .padding(.vertical, Space.s)
    }

    private func groupRow(_ group: PermissionMatrixModel.Group) -> some View {
        HStack(spacing: 0) {
            Text(group.title)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityAddTraits(.isHeader)
            // The group's tri-state marks summarize for editing; read-only, the rows say it all.
            if !isReadOnly {
                ForEach(model.columns) { column in
                    let cells = model.cells(group: group, column: column.id)
                    PanelCheckbox(MatrixMath.triState(cells), locked: MatrixMath.isLocked(cells))
                        .frame(width: columnWidth, height: PanelMetrics.minTapTarget)
                        .accessibilityHidden(true)
                }
            }
        }
        .padding(.leading, Self.leadingInset)
        .padding(.trailing, Self.trailingInset)
        .frame(minHeight: 40)
        .background(CuvenColor.panelInner)
    }

    /// One row over `columns`: in a read-only matrix with `onSelectRow`, title and cells are one
    /// button with a trailing chevron and a highlight from edge to edge.
    @ViewBuilder
    private func matrixRow(_ row: PermissionMatrixModel.Row, columns: [PermissionMatrixModel.Column]) -> some View {
        let content = HStack(alignment: .center, spacing: 0) {
            rowTitle(row)
            ForEach(columns) { column in
                cell(row: row, column: column)
                    .frame(width: columnWidth)
            }
            if showsDisclosure {
                Image(systemName: "chevron.right")
                    .font(.system(size: chevronSize, weight: .semibold))
                    .foregroundStyle(CuvenColor.panelTextTertiary)
                    .frame(width: disclosureWidth, alignment: .trailing)
                    .accessibilityHidden(true)
            }
        }
        .padding(.leading, Self.leadingInset)
        .padding(.trailing, Self.trailingInset)
        .frame(minHeight: PanelMetrics.rowMinHeight)
        if showsDisclosure, let onSelectRow {
            Button {
                onSelectRow(row.id)
            } label: {
                content
            }
            .buttonStyle(PanelRowButtonStyle(bleed: 0))
            .accessibilityLabel(spokenRow(row, columns: columns))
            .accessibilityHint("查看详情")
        } else {
            content
        }
    }

    private func rowTitle(_ row: PermissionMatrixModel.Row) -> some View {
        VStack(alignment: .leading, spacing: 2) {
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
    }

    @ViewBuilder
    private var disclosureSpacer: some View {
        if showsDisclosure {
            Color.clear.frame(width: disclosureWidth, height: 1)
        }
    }

    private func cell(row: PermissionMatrixModel.Row, column: PermissionMatrixModel.Column) -> some View {
        let state = row.cell(column.id)
        let key = PermissionMatrixModel.key(row: row.id, column: column.id)
        let editable = onToggle != nil && state.isEditable
        return Group {
            if !state.applies {
                Color.clear.frame(width: PanelMetrics.checkbox, height: PanelMetrics.checkbox)
            } else if onToggle == nil {
                // Read-only: the mark itself, at full strength, never a disabled control.
                PanelCheckbox(state)
                    .frame(width: PanelMetrics.minTapTarget, height: PanelMetrics.minTapTarget)
            } else {
                // Editable matrix: a locked cell keeps the dimmed control, which says it cannot change.
                checkbox(PanelCheckbox(state)) {
                    onToggle?(row.id, column.id)
                }
                .disabled(!state.isEditable)
                .overlay(alignment: .center) {
                    PanelChangedDot(visible: changed.contains(key))
                        .offset(x: PanelMetrics.checkbox / 2, y: -PanelMetrics.checkbox / 2)
                }
            }
        }
        .frame(minWidth: PanelMetrics.minTapTarget, minHeight: PanelMetrics.minTapTarget)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(column.spokenTitle)，\(row.title)")
        .accessibilityValue(spoken(state) + (changed.contains(key) ? "，未保存" : ""))
        .accessibilityAddTraits(editable ? .isButton : [])
        .modifier(MatrixCellAction(enabled: editable) { onToggle?(row.id, column.id) })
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

    /// A row button's label: 「后量子加密，标准模式：未开启，智能模式：已强制，…」.
    private func spokenRow(_ row: PermissionMatrixModel.Row, columns: [PermissionMatrixModel.Column]) -> String {
        var parts = [row.title]
        if let subtitle = row.subtitle { parts.append(subtitle) }
        for column in columns {
            parts.append("\(column.spokenTitle)：\(spoken(row.cell(column.id)))")
        }
        return parts.joined(separator: "，")
    }

    // MARK: Accessibility sizes

    private var selectedColumn: String {
        if model.columns.contains(where: { $0.id == focusedColumn }) { return focusedColumn }
        if let currentColumn, model.columns.contains(where: { $0.id == currentColumn }) { return currentColumn }
        return model.columns.first?.id ?? ""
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
                        matrixRow(row, columns: [column])
                        PanelDivider()
                    }
                }
            }
        }
    }
}

/// The cell's VoiceOver action, only where activating it does something.
private struct MatrixCellAction: ViewModifier {
    let enabled: Bool
    let action: () -> Void

    func body(content: Content) -> some View {
        if enabled {
            content.accessibilityAction { action() }
        } else {
            content
        }
    }
}
