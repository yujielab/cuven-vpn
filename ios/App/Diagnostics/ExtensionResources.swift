import Foundation

/// 诊断 › 扩展资源 (ROADMAP16 W1 and §1.7, device gates B0 and LEDGER): the packet tunnel extension's
/// memory as it reported it in a `cuven.stats.v1` reply (`TunnelStatsSnapshot.memory`). Numbers only:
/// read when the page opens and on ↻ 重新读取, kept in memory, never stored or sent anywhere. The
/// owner reads the rows on a device and sends the 拷贝 text back.
struct ExtensionResources: Equatable, Sendable {
    /// What the page could read.
    enum Reading: Equatable, Sendable {
        /// The tunnel is not up: there is no extension to ask.
        case notConnected
        /// The extension answered without memory figures: it is older than this app, or neither the
        /// system nor the core reported one.
        case noFigures
        /// No reply carried a snapshot. `refused`: the app's signature keeps iOS from delivering
        /// its messages, so only 监控's 统计中转 can bring figures.
        case unreadable(StatsReadFailure, refused: Bool)
        case figures(TunnelStatsSnapshot.Memory)
    }

    /// Where the figures came from.
    enum Source: Equatable, Sendable {
        /// This page's own `cuven.stats.v1` request.
        case message
        /// The snapshot 监控 accepted last (through a message or the 统计中转).
        case monitor
    }

    var reading: Reading
    /// When the reply arrived; nil without figures.
    var readAt: Date?
    var source: Source = .message

    // MARK: Rows

    /// The headline of the card: what the rows show, or why there are none.
    var headline: String {
        switch reading {
        case .notConnected: "连接后显示"
        case .noFigures: "隧道扩展没有报告内存数据"
        case .unreadable(_, let refused): refused ? "打开「连接详情」后可见" : "暂时读不到隧道扩展的数据"
        case .figures(let memory): Self.withinCeilings(memory) ? "内存在预算内" : "内存超出预算"
        }
    }

    /// The line under the headline.
    var detail: String {
        switch reading {
        case .notConnected:
            return "数值来自正在运行的隧道扩展"
        case .noFigures:
            return "正在运行的隧道扩展早于此版本：断开后重新连接一次"
        case .unreadable(let failure, let refused):
            return refused ? "签名不允许应用直接与隧道扩展通信；「连接详情」经统计中转读到数据后，这里显示最近一次的数值" : failure.reason
        case .figures:
            guard let readAt else { return "" }
            let time = readAt.formatted(date: .omitted, time: .standard)
            return source == .monitor ? "读取于 \(time) · 来自「连接详情」最近一次读到的数据" : "读取于 \(time)"
        }
    }

    /// The figures as key/value rows, in the 诊断 详细信息 style; empty without figures.
    var rows: [DiagnosticsDocument.Row] {
        guard case .figures(let memory) = reading else { return [] }
        typealias Memory = TunnelStatsSnapshot.Memory
        var rows = [
            DiagnosticsDocument.Row(
                key: "内存占用", value: Self.mib(memory.footprint),
                mark: Self.mark(memory.footprint, ceiling: Memory.footprintCeiling),
                footnote: "iOS 计入扩展上限的内存（phys_footprint），预算 \(Self.mib(Memory.footprintCeiling))"
            ),
            DiagnosticsDocument.Row(
                key: "峰值（本次扩展进程）", value: Self.mib(memory.peak),
                footnote: "扩展进程启动以来的最高值"
            ),
            DiagnosticsDocument.Row(
                key: "距系统上限", value: Self.mib(memory.available),
                footnote: memory.available == nil ? "系统没有给出上限" : "再多用这么多，iOS 就会结束隧道扩展"
            ),
        ]
        if let limit = Self.limit(memory) {
            rows.append(DiagnosticsDocument.Row(key: "系统上限（推算）", value: Self.mib(limit),
                                                footnote: "内存占用加距系统上限"))
        }
        rows.append(DiagnosticsDocument.Row(
            key: "Go 堆（存活）", value: Self.mib(memory.goHeap),
            mark: Self.mark(memory.goHeap, ceiling: Memory.goHeapCeiling),
            footnote: "上次垃圾回收后仍在使用的 Go 内存，预算 \(Self.mib(Memory.goHeapCeiling))"
        ))
        rows.append(DiagnosticsDocument.Row(
            key: "Go 垃圾回收", value: memory.gcCycles.map { "\($0) 次" } ?? "—",
            footnote: "扩展进程启动以来的次数"
        ))
        rows.append(DiagnosticsDocument.Row(
            key: "CPU 时间", value: Self.seconds(memory.cpuMillis),
            footnote: "扩展进程启动以来占用 CPU 的时间（用户态加内核态）；只在读取时计算，不保存"
        ))
        rows.append(DiagnosticsDocument.Row(
            key: "空闲时发出的包", value: memory.idlePackets.map { "\($0) 个" } ?? "—",
            footnote: "本次连接中没有网页或应用流量时，通道仍发出的包（保活、掩护流量和探测）"
        ))
        if let wakeups = memory.wakeups {
            rows.append(DiagnosticsDocument.Row(
                key: "唤醒次数", value: "\(wakeups) 次" + (memory.idleWakeups.map { "（深度空闲 \($0) 次）" } ?? ""),
                footnote: "扩展进程启动以来 CPU 被唤醒的次数（含定时器）；括号内是从深度空闲状态唤醒的次数，最耗电。只在读取时计算，不保存"
            ))
        }
        return rows
    }

    /// The 拷贝 text: what the owner sends back for B0 and LEDGER. Numbers, marks and the app
    /// version only.
    func text(appVersion: String) -> String {
        var lines = ["Cuven Solomon 扩展资源", "应用版本：\(appVersion)", "\(headline)：\(detail)"]
        for row in rows {
            lines.append("\(row.key)：\(row.shownValue)" + (row.footnote.map { "（\($0)）" } ?? ""))
        }
        return lines.joined(separator: "\n")
    }

    // MARK: Figures

    /// Bytes as MiB with one decimal, the ledgers' unit (core/REGISTRY.md §1.7); 「—」 when not
    /// reported, never 0.
    static func mib(_ bytes: Int64?) -> String {
        guard let bytes, bytes >= 0, bytes <= (Int64.max - (1 << 19)) / 10 else { return "—" }
        let tenths = (bytes * 10 + (1 << 19)) >> 20
        return "\(tenths / 10).\(tenths % 10) MiB"
    }

    /// Milliseconds as seconds with one decimal; 「—」 when not reported.
    static func seconds(_ millis: Int64?) -> String {
        guard let millis, millis >= 0 else { return "—" }
        let tenths = (millis + 50) / 100
        return "\(tenths / 10).\(tenths % 10) s"
    }

    /// ✓ at or below the ceiling, ⚠ above it; no mark when not reported.
    static func mark(_ bytes: Int64?, ceiling: Int64) -> DiagnosticsDocument.Row.Mark? {
        guard let bytes else { return nil }
        return bytes <= ceiling ? .pass : .warn
    }

    /// The extension's memory limit as the system applies it: what it uses plus what it may still
    /// use. nil unless both were reported.
    static func limit(_ memory: TunnelStatsSnapshot.Memory) -> Int64? {
        guard let footprint = memory.footprint, let available = memory.available else { return nil }
        let (sum, overflow) = footprint.addingReportingOverflow(available)
        return overflow ? nil : sum
    }

    /// No reported figure is above its ceiling (a figure that was not reported cannot fail).
    static func withinCeilings(_ memory: TunnelStatsSnapshot.Memory) -> Bool {
        mark(memory.footprint, ceiling: TunnelStatsSnapshot.Memory.footprintCeiling) != .warn
            && mark(memory.goHeap, ceiling: TunnelStatsSnapshot.Memory.goHeapCeiling) != .warn
    }

    // MARK: From a read

    /// The page's reading: the reply to its own request when that holds a snapshot; else the
    /// snapshot 监控 accepted last, when there is one for the running tunnel; else why there is none.
    static func make(
        connected: Bool, reply: StatsReadResult?, monitor: (snapshot: TunnelStatsSnapshot, at: Date)?,
        refused: Bool, now: Date
    ) -> ExtensionResources {
        guard connected else { return ExtensionResources(reading: .notConnected) }
        if case .snapshot(let snapshot) = reply {
            return from(snapshot, at: now, source: .message)
        }
        if let monitor {
            return from(monitor.snapshot, at: monitor.at, source: .monitor)
        }
        let failure: StatsReadFailure
        if case .failure(let reason) = reply { failure = reason } else { failure = .noReply }
        return ExtensionResources(reading: .unreadable(failure, refused: refused))
    }

    private static func from(_ snapshot: TunnelStatsSnapshot, at: Date, source: Source) -> ExtensionResources {
        guard let memory = snapshot.memory else { return ExtensionResources(reading: .noFigures) }
        return ExtensionResources(reading: .figures(memory), readAt: at, source: source)
    }
}
