import Foundation

// 诊断与安全 › 安全组件 (SPEC11 §3.5, VISUAL11 §3.2): which protection each mode gives with the saved
// configuration. Rows are the core's components (`ModulesList`), grouped 传输加密 / 防泄漏 / 隐私 /
// 智能模块; columns are 标准, 智能模式 and 高安全模式. A cell is
// - `.locked` (grey check): enforced, either by that mode or always (the component cannot be off);
// - `.on` (blue check): on because of the user's own settings, which that mode leaves alone;
// - `.off` (empty box): off with the current settings;
// - `.unavailable` (nothing, M11): does not apply to this server's protocol or in that mode.
// The rules mirror VPNProfile's own (`strict`, `blocksLAN`, `preventsBypass`,
// `ExemptionGate`), so the matrix never claims more than the tunnel does. Foundation only, so the
// Linux XCTests run.

enum SecurityMode: String, CaseIterable, Identifiable, Hashable, Sendable {
    case standard, smart, high

    var id: Self { self }

    /// The column header (VISUAL11 §3.2: short names, full names for VoiceOver).
    var shortTitle: String {
        switch self {
        case .standard: "标准"
        case .smart: "智能"
        case .high: "高安全"
        }
    }

    var title: String {
        switch self {
        case .standard: "标准模式"
        case .smart: "智能模式"
        case .high: "高安全模式"
        }
    }

    /// The mode a saved configuration runs in. Smart mode wins over a high-security flag it may
    /// also carry, as everywhere else in the app.
    init(profile: VPNProfile) {
        if profile.smartMode {
            self = .smart
        } else if profile.highSecurity {
            self = .high
        } else {
            self = .standard
        }
    }

    /// High-security and smart mode share the strict policy: all-network routing, LAN blocking,
    /// HTTPS DNS and the strict packet policy (VPNProfile.strict).
    var isStrict: Bool { self != .standard }
}

/// The component ids of core/modules (definitions.go) that the matrix knows how to place. An
/// unknown id from a newer core is still shown: always enforced when fixed, otherwise not applicable.
enum SecurityComponentID {
    static let certificatePinning = "certificate-pinning"
    static let envelope = "envelope-v3"
    static let postQuantum = "post-quantum"
    static let failClosed = "fail-closed"
    static let alwaysBlocked = "always-blocked"
    static let preventBypass = "prevent-bypass"
    static let lanBlocking = "lan-blocking"
    static let coverTraffic = "cover-traffic"
    static let domainRisk = "domain-risk"
    static let exemptionGuard = "exemption-guard"
    static let throttle = "throttle"
    /// Dropped from the matrix: no setting turns it on.
    static let shaper = "shaper"
}

struct SecurityMatrixRow: Equatable, Identifiable, Sendable {
    let entry: ModuleEntry
    let cells: [SecurityMode: MatrixCellState]

    var id: String { entry.id }

    func cell(_ mode: SecurityMode) -> MatrixCellState { cells[mode] ?? .unavailable }
}

struct SecurityMatrixGroup: Equatable, Identifiable, Sendable {
    let title: String
    let rows: [SecurityMatrixRow]

    var id: String { title }
}

enum SecurityMatrix {
    /// The row groups SPEC11 §3.5 names, in its order; a group a newer core adds follows them.
    static let groupOrder = ["传输加密", "防泄漏", "隐私", "智能模块"]

    /// The rows the matrix lists: 报文大小整形 is gone (the app never turns it on), and while Cuven Sulfur
    /// is enabled it stands in for the modules it supersedes, so each protection is listed once.
    static func shown(_ entries: [ModuleEntry]) -> [ModuleEntry] {
        let sulfur = entries.first { $0.id == ModuleEntry.sulfurID }
        return entries.filter { entry in
            if entry.id == SecurityComponentID.shaper { return false }
            if let sulfur, sulfur.supersedes.contains(entry.id) { return false }
            return entry.supersededBy != ModuleEntry.sulfurID
        }
    }

    /// The row groups, each row with its three cells.
    static func groups(entries: [ModuleEntry], profile: VPNProfile) -> [SecurityMatrixGroup] {
        let made = ComponentGroups.make(shown(entries))
        let ordered = made.enumerated().sorted { a, b in
            let rankA = groupOrder.firstIndex(of: a.element.title) ?? groupOrder.count + a.offset
            let rankB = groupOrder.firstIndex(of: b.element.title) ?? groupOrder.count + b.offset
            return rankA < rankB
        }.map(\.element)
        return ordered.map { group in
            SecurityMatrixGroup(title: group.title, rows: group.entries.map { entry in
                SecurityMatrixRow(entry: entry, cells: Dictionary(uniqueKeysWithValues: SecurityMode.allCases.map {
                    ($0, cell(entry, mode: $0, profile: profile))
                }))
            })
        }
    }

    /// 「n / m 项已启用」 for one column: cells that are on (enforced or by setting) among those
    /// that apply.
    static func summary(_ groups: [SecurityMatrixGroup], mode: SecurityMode) -> (on: Int, total: Int) {
        MatrixMath.count(groups.flatMap(\.rows).map { $0.cell(mode) })
    }

    /// The modules whose activated version failed verification and fell back to the built-in one.
    static func fallbacks(_ entries: [ModuleEntry]) -> [ModuleEntry] {
        entries.filter { $0.isReplaceable && $0.status == .fallback }
    }

    static func cell(_ entry: ModuleEntry, mode: SecurityMode, profile: VPNProfile) -> MatrixCellState {
        let cuven = profile.transport == .cuvenWG
        // 例外网络 never applies in high-security mode (ExemptionGate, BRIEF6).
        let exemptionsApply = mode != .high
        switch entry.id {
        case SecurityComponentID.certificatePinning:
            // Whenever the code carries a pin, the core accepts that certificate only.
            return profile.certificatePin != nil ? .locked : .unavailable
        case SecurityComponentID.envelope:
            return cuven ? .locked : .unavailable
        case SecurityComponentID.postQuantum:
            // Hysteria 2 only (X25519MLKEM768); Cuven Solomon's TLS 1.3 negotiates its own.
            guard !cuven else { return .unavailable }
            if mode == .smart { return .locked }
            return profile.requirePostQuantum ? .on : .off
        case SecurityComponentID.failClosed, SecurityComponentID.alwaysBlocked:
            return .locked
        case SecurityComponentID.preventBypass:
            if mode.isStrict { return .locked }
            return profile.preventBypass || profile.alwaysOn ? .on : .off
        case SecurityComponentID.lanBlocking:
            if mode.isStrict { return .locked }
            return profile.blockLAN ? .on : .off
        case SecurityComponentID.coverTraffic:
            // No mode forces it; 混淆强度 decides (Hysteria 2 randomizes keepalives only).
            return profile.obfuscationLevel == .off ? .off : .on
        case SecurityComponentID.domainRisk, SecurityComponentID.exemptionGuard:
            return exemptionsApply ? .locked : .unavailable
        case SecurityComponentID.throttle:
            // The throttle controller measures the HTTPS/3 carrier, which smart mode always uses.
            guard cuven else { return .unavailable }
            return profile.https3Camouflage || mode == .smart ? .locked : .unavailable
        case ModuleEntry.sulfurID:
            // One model with the two heads of the rows it replaces: 识别可疑域名 (where 例外网络 applies) and
            // 发现限速 (the HTTPS/3 carrier).
            let throttle = cuven && (profile.https3Camouflage || mode == .smart)
            return exemptionsApply || throttle ? .locked : .unavailable
        default:
            return entry.kind == .fixed ? .locked : .unavailable
        }
    }
}

extension SecurityMatrix {
    /// The read-only permission matrix (ref R4): columns 标准 / 智能 / 高安全 (full names for
    /// VoiceOver), the groups as rows.
    static func model(_ groups: [SecurityMatrixGroup]) -> PermissionMatrixModel {
        PermissionMatrixModel(
            columns: SecurityMode.allCases.map {
                PermissionMatrixModel.Column($0.rawValue, title: $0.shortTitle, spokenTitle: $0.title)
            },
            groups: groups.map { group in
                PermissionMatrixModel.Group(id: group.title, title: group.title, rows: group.rows.map { row in
                    PermissionMatrixModel.Row(
                        id: row.id, title: row.entry.title, subtitle: subtitle(row.entry),
                        cells: Dictionary(uniqueKeysWithValues: SecurityMode.allCases.map { ($0.rawValue, row.cell($0)) })
                    )
                })
            }
        )
    }

    /// Only a module that is not on its built-in version says so under its title.
    static func subtitle(_ entry: ModuleEntry) -> String? {
        guard entry.isReplaceable else { return nil }
        switch entry.status {
        case .fallback: return "已回落到内置 v\(entry.builtinVersion)"
        default: return entry.isOnDownloadedVersion ? entry.versionChip : nil
        }
    }
}
