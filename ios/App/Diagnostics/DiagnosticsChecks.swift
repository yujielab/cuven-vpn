import Foundation

/// The checks of a diagnostics document as 诊断 shows them: each row once, under a title that
/// names its block where the same key appears in two (the app's and the extension's signature).
/// Pure, so the Linux tests cover it.
enum DiagnosticsChecks {
    struct Check: Identifiable, Equatable {
        let id: String
        let title: String
        let row: DiagnosticsDocument.Row

        /// One line on what is wrong and, where the row has one, what to do.
        var hint: String {
            [row.value, row.footnote].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
        }
    }

    /// 「全部正常」 when nothing needs attention, otherwise the verdict.
    static func headline(_ document: DiagnosticsDocument) -> String {
        document.verdict.level == .ok && issues(document).isEmpty ? "全部正常" : document.verdictLine
    }

    /// The ✗ rows, then the ⚠ rows.
    static func issues(_ document: DiagnosticsDocument) -> [Check] {
        let all = checks(document)
        return all.filter { $0.row.mark == .fail } + all.filter { $0.row.mark == .warn }
    }

    /// The ✓ rows.
    static func passing(_ document: DiagnosticsDocument) -> [Check] {
        checks(document).filter { $0.row.mark == .pass }
    }

    /// 「A. 隧道扩展签名」 → 「隧道扩展签名」, 「B. 消息（本次运行，只在内存中）」 → 「消息」.
    static func shortTitle(_ section: String) -> String {
        var title = Substring(section)
        if let dot = title.firstIndex(of: "."), title.distance(from: title.startIndex, to: dot) <= 2 {
            title = title[title.index(after: dot)...]
        }
        if let paren = title.firstIndex(of: "（") {
            title = title[..<paren]
        }
        return title.trimmingCharacters(in: .whitespaces)
    }

    private static func checks(_ document: DiagnosticsDocument) -> [Check] {
        var keyCount: [String: Int] = [:]
        for section in document.sections {
            for key in Set(section.rows.map(\.key)) { keyCount[key, default: 0] += 1 }
        }
        var out: [Check] = []
        for (sectionIndex, section) in document.sections.enumerated() {
            for (rowIndex, row) in section.rows.enumerated() where row.mark != nil {
                let shared = (keyCount[row.key] ?? 0) > 1
                out.append(Check(id: "\(sectionIndex)-\(rowIndex)",
                                 title: shared ? "\(shortTitle(section.title)) · \(row.key)" : row.key,
                                 row: row))
            }
        }
        return out
    }
}
