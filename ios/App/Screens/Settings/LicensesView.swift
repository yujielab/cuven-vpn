import SwiftUI

// 设置 › 开源许可 (DESIGN-UI §2.4.5, §5.4; SPEC-UI §8.9). The list is generated from the vendored
// Go modules by scripts/gen-licenses.sh into ios/App/Resources/OpenSourceLicenses.json, which
// XcodeGen bundles from the ios/App source path. A Go test fails while the file is stale.

/// The bundled license list.
struct OpenSourceLicenseList: Decodable, Sendable {
    struct Component: Decodable, Identifiable, Hashable, Sendable {
        struct File: Decodable, Hashable, Sendable {
            /// The path relative to the module root, e.g. `LICENSE` or `LICENSE.md`.
            let name: String
            let text: String
        }

        /// The Go module path, or `go` for the Go standard library and runtime.
        let module: String
        let name: String
        let version: String
        /// An SPDX identifier, or `NOASSERTION` when the files hold several licenses or an
        /// unrecognized one.
        let license: String
        let files: [File]

        var id: String { module }

        /// The license chip: the SPDX identifier, or a pointer to the full text.
        var licenseTitle: String {
            license == "NOASSERTION" ? "见许可证全文" : license
        }
    }

    let components: [Component]
}

/// Reads and caches the bundled list off the main actor (about 55 KB of JSON).
actor OpenSourceLicenseCatalog {
    static let shared = OpenSourceLicenseCatalog()

    private var cached: OpenSourceLicenseList?

    /// nil when the file is missing or invalid.
    func list() -> OpenSourceLicenseList? {
        if let cached { return cached }
        guard let url = Bundle.main.url(forResource: "OpenSourceLicenses", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let list = try? JSONDecoder().decode(OpenSourceLicenseList.self, from: data),
              !list.components.isEmpty else { return nil }
        cached = list
        return list
    }
}

/// The component list: name, module path, version and license, each opening the full text.
struct LicensesView: View {
    private enum Loading {
        case loading
        case loaded([OpenSourceLicenseList.Component])
        case failed
    }

    @State private var loading = Loading.loading

    var body: some View {
        SettingsPage("开源许可") {
            VStack(alignment: .leading, spacing: Space.m) {
                PageLead("Cuven Solomon 使用的开源组件及其许可证。")
                switch loading {
                case .loading:
                    EmptyView()
                case .failed:
                    Callout("许可证列表不可用。", tone: .neutral)
                case .loaded(let components):
                    VStack(alignment: .leading, spacing: Space.xs) {
                        CuvenCard {
                            ForEach(components) { component in
                                LicenseRow(component: component)
                            }
                        }
                        SettingsFootnote("以上组件编入 Cuven Solomon 隧道扩展。仅用于构建的工具（如 golang.org/x/tools）未包含在应用中。WireGuard® 是 Jason A. Donenfeld 的注册商标。")
                    }
                }
            }
        }
        .task {
            guard case .loading = loading else { return }
            if let list = await OpenSourceLicenseCatalog.shared.list() {
                loading = .loaded(list.components)
            } else {
                loading = .failed
            }
        }
    }
}

private struct LicenseRow: View {
    let component: OpenSourceLicenseList.Component

    var body: some View {
        NavigationLink(value: SettingsRoute.license(component.module)) {
            HStack(alignment: .center, spacing: Layout.controlGap) {
                VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                    Text(component.name)
                        .cuvenFont(.rowTitle, color: CuvenColor.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                    if component.module != component.name.lowercased() {
                        Text(component.module)
                            .font(.caption.monospaced())
                            .foregroundStyle(CuvenColor.textTertiary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    LicenseChips(component: component)
                        .padding(.top, Layout.chipTopGap - Layout.rowTextSpacing)
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                CuvenChevron()
            }
            .padding(.vertical, Layout.rowPaddingV)
            .frame(maxWidth: .infinity, minHeight: Layout.rowMinHeight, alignment: .leading)
            .cuvenCardRow()
        }
        .buttonStyle(CuvenRowButtonStyle())
    }
}

/// Version and license chips; they wrap under each other when the row is narrow.
private struct LicenseChips: View {
    let component: OpenSourceLicenseList.Component

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Space.xs) {
                ValueChip(component.version)
                ValueChip(component.licenseTitle)
            }
            VStack(alignment: .leading, spacing: Space.xs) {
                ValueChip(component.version)
                ValueChip(component.licenseTitle)
            }
        }
    }
}

/// One component's license files in full, selectable, in solid cards.
struct LicenseDetailView: View {
    let module: String

    @State private var component: OpenSourceLicenseList.Component?
    @State private var failed = false

    var body: some View {
        SettingsPage(component?.name ?? Self.lastElement(module)) {
            if let component {
                VStack(alignment: .leading, spacing: Space.s) {
                    Text(component.module)
                        .font(.subheadline.monospaced())
                        .foregroundStyle(CuvenColor.textSecondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    LicenseChips(component: component)
                }
                ForEach(component.files, id: \.name) { file in
                    CardSection(file.name) {
                        CuvenCard {
                            // Reflowed prose reads better proportional than in the monospaced
                            // face the hard-wrapped original needed.
                            Text(LicenseText.reflowed(file.text))
                                .font(.footnote)
                                .foregroundStyle(CuvenColor.textPrimary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
            } else if failed {
                Callout("许可证列表不可用。", tone: .neutral)
            }
        }
        .task {
            guard component == nil else { return }
            let list = await OpenSourceLicenseCatalog.shared.list()
            if let match = list?.components.first(where: { $0.module == module }) {
                component = match
            } else {
                failed = true
            }
        }
    }

    private static func lastElement(_ path: String) -> String {
        path.split(separator: "/").last.map(String.init) ?? path
    }
}

/// License files are hard-wrapped at about 80 columns, which wraps raggedly in a phone-width
/// column. For display only, lines of a paragraph are joined; blank lines, list items
/// (`*`, `-`, `(a)`, `1.`) and separator lines keep their own line. The words are unchanged.
enum LicenseText {
    static func reflowed(_ text: String) -> String {
        var lines: [String] = []
        var current: String?
        func flush() {
            if let line = current {
                lines.append(line)
                current = nil
            }
        }
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        for raw in normalized.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty {
                flush()
                if let last = lines.last, !last.isEmpty { lines.append("") }
                continue
            }
            if isSeparator(line) {
                flush()
                lines.append(line)
                continue
            }
            if let joined = current, !startsItem(line) {
                current = joined + " " + line
            } else {
                flush()
                current = line
            }
        }
        flush()
        while lines.last == "" { lines.removeLast() }
        return lines.joined(separator: "\n")
    }

    /// A list item: a bullet, or a marker such as `(a)`, `(1)`, `1.` or `2)` followed by a space.
    private static func startsItem(_ line: String) -> Bool {
        guard let first = line.first else { return false }
        if first == "*" || first == "-" || first == "•" { return true }
        if first == "(", let close = line.firstIndex(of: ")"),
           line.distance(from: line.startIndex, to: close) <= 4 {
            return true
        }
        let digits = line.prefix(while: { $0.isASCII && $0.isNumber })
        guard !digits.isEmpty, digits.count <= 2 else { return false }
        let rest = line.dropFirst(digits.count)
        return (rest.hasPrefix(". ") || rest.hasPrefix(") ")) || rest == "." || rest == ")"
    }

    /// A line of only rule characters, such as `------` or `=====`.
    private static func isSeparator(_ line: String) -> Bool {
        line.count >= 3 && line.allSatisfy { "-=_*~ ".contains($0) }
    }
}
