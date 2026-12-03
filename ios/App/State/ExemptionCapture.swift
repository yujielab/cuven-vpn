import Combine
import CuvenEnroll
import Foundation

// The 例外网络 capture flow on the app side (DESIGN6-capture §5.2, §9.2): start a capture in the tunnel
// extension, poll its status while the app is active, stop it, fetch the result once, tell the extension to
// discard it at once, clean it with the core's cleaner, and hand the candidates to the review sheet. Captured
// names live only in this object's memory and are released when the review closes.

/// A candidate rule from the cleaner (core/exempt/clean).
struct CaptureCandidate: Decodable, Identifiable, Equatable, Sendable {
    struct Flag: Decodable, Equatable, Sendable {
        let code: String
        let detail: String?
    }

    struct Member: Decodable, Equatable, Sendable {
        let name: String
        let count: Int
    }

    let domain: String
    let exact: Bool
    let section: String
    let checked: Bool
    let hard: String?
    let risks: [Flag]?
    let cautions: [String]?
    let carvedOut: Int?
    let members: [Member]
    let events: Int
    let active: Int

    var id: String { (exact ? "=" : "*.") + domain }
    var rule: ExemptionRule { ExemptionRule(domain: domain, exact: exact) }
    var blocked: Bool { hard != nil }
    var risky: Bool { !(risks ?? []).isEmpty }
}

/// The cleaner's output.
struct CaptureCleanResult: Decodable, Equatable, Sendable {
    let v: Int
    let candidates: [CaptureCandidate]
    let ignored: Int
    let alreadyExempt: Int
    let capacity: Int
    let truncated: Int

    static func decode(_ json: String) -> CaptureCleanResult? {
        try? JSONDecoder().decode(CaptureCleanResult.self, from: Data(json.utf8))
    }
}

@MainActor
final class ExemptionCapture: ObservableObject {
    static let shared = ExemptionCapture()

    enum Phase: Equatable {
        case idle
        case starting
        case capturing
        case stopping
        /// The cleaned result waits for the review sheet.
        case review
        /// Something went wrong; the text says what, and the user can try again.
        case failed(String)
    }

    @Published private(set) var phase: Phase = .idle
    /// The latest status while capturing (seconds, names).
    @Published private(set) var status: CaptureStatus?
    /// The cleaned candidates while the review sheet is open; nil otherwise.
    @Published private(set) var result: CaptureCleanResult?
    /// Status polls that went unanswered in a row.
    @Published private(set) var missedPolls = 0

    private var captureID: String?
    private var session: String?
    private var poller: Task<Void, Never>?

    var capturing: Bool { phase == .capturing || phase == .starting || phase == .stopping }

    /// Why a capture cannot start now; nil when it can.
    func startBlockReason(_ vpn: VPNController) -> String? {
        if !vpn.exemptions.enabled { return "先开启「例外网络」。" }
        if !vpn.exemptionsAllowed { return "高安全模式下不可用。" }
        if vpn.status != .connected && vpn.status != .reasserting { return "连接 VPN 后才能采集。" }
        return nil
    }

    func start(_ vpn: VPNController) async {
        guard !capturing, startBlockReason(vpn) == nil else { return }
        let id = UUID().uuidString
        captureID = id
        phase = .starting
        status = nil
        missedPolls = 0
        var reply = await request(.start, id: id, vpn: vpn)
        if reply == nil {
            reply = await request(.start, id: id, vpn: vpn)
        }
        guard let reply else {
            fail(await unanswered("无法开始采集。隧道没有响应，请稍后重试。"))
            return
        }
        guard reply.state == "capturing", reply.id == id else {
            fail(reply.state == "unavailable" ? Self.unavailableText : "无法开始采集。")
            return
        }
        session = reply.session
        status = reply
        phase = .capturing
        startPolling(vpn)
    }

    /// Picks up a capture that runs in the extension, for example after the app was relaunched.
    func restore(_ vpn: VPNController) async {
        guard phase == .idle, vpn.status == .connected || vpn.status == .reasserting,
              let reply = await request(.status, id: "", vpn: vpn) else { return }
        switch reply.state {
        case "capturing":
            captureID = reply.id
            session = reply.session
            status = reply
            phase = .capturing
            startPolling(vpn)
        case "stopped":
            captureID = reply.id
            session = reply.session
            await collect(vpn)
        default:
            break
        }
    }

    func stop(_ vpn: VPNController) async {
        guard phase == .capturing, let id = captureID else { return }
        phase = .stopping
        poller?.cancel()
        for _ in 0..<3 {
            if let reply = await request(.stop, id: id, vpn: vpn), reply.id == id { break }
        }
        await collect(vpn)
    }

    /// Ends a capture without reviewing it; the extension wipes what it recorded.
    func cancel(_ vpn: VPNController) async {
        poller?.cancel()
        if let id = captureID {
            _ = await request(.discard, id: id, vpn: vpn)
        }
        reset()
    }

    /// Closes the review: adds the chosen rules (already checked by the cleaner) or nothing.
    func finishReview(adding rules: [ExemptionRule], vpn: VPNController) async {
        result = nil
        phase = .idle
        if !rules.isEmpty {
            await vpn.addExemptionRules(rules)
        }
    }

    func dismissFailure() {
        if case .failed = phase { phase = .idle }
    }

    // MARK: Internals

    private static let unavailableText = "这次连接没有启用例外网络。请先开启「例外网络」并重新连接 VPN。"
    /// The failure when 诊断's verdict is that the signature refuses app↔extension messages; the
    /// page links to 诊断 with it.
    static let signatureText = "采集需要与隧道扩展通信，当前签名不允许。"

    /// `text`, or `signatureText` when the signature is why the extension did not answer.
    private func unanswered(_ text: String) async -> String {
        await SigningState.shared.load()
        return SigningState.shared.blocksMessages ? Self.signatureText : text
    }

    private func reset() {
        poller?.cancel()
        poller = nil
        captureID = nil
        session = nil
        status = nil
        result = nil
        missedPolls = 0
        phase = .idle
    }

    private func fail(_ text: String) {
        poller?.cancel()
        captureID = nil
        session = nil
        status = nil
        phase = .failed(text)
    }

    private func startPolling(_ vpn: VPNController) {
        poller?.cancel()
        poller = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self, !Task.isCancelled else { return }
                await self.poll(vpn)
            }
        }
    }

    private func poll(_ vpn: VPNController) async {
        guard phase == .capturing, let id = captureID else { return }
        guard let reply = await request(.status, id: id, vpn: vpn) else {
            missedPolls += 1
            return
        }
        missedPolls = 0
        if reply.session != session || reply.id != id || reply.state == "idle" || reply.state == "unavailable" {
            fail("采集已中断。VPN 重新启动后，已采集的域名已清除。可以重新开始采集。")
            return
        }
        status = reply
        if reply.state == "stopped" {
            poller?.cancel()
            await collect(vpn)
        }
    }

    /// Fetches the result (up to 3 tries), discards it in the extension at once, and cleans it.
    private func collect(_ vpn: VPNController) async {
        guard let id = captureID else { return }
        var observations: [CaptureObservation]?
        for attempt in 0..<3 {
            if attempt > 0 { try? await Task.sleep(for: .seconds(1)) }
            if let reply = await request(.result, id: id, vpn: vpn, timeout: .seconds(5)), reply.id == id,
               reply.state == "stopped" {
                observations = reply.obs ?? []
                break
            }
        }
        guard let observations else {
            fail(await unanswered("无法读取采集结果。请重新采集。"))
            return
        }
        _ = await request(.discard, id: id, vpn: vpn)
        captureID = nil
        let input = CleanInput(obs: observations, rules: vpn.exemptions.rules, serverHosts: vpn.exemptionServerHosts)
        guard let data = try? JSONEncoder().encode(input),
              let cleaned = CaptureCleanResult.decode(MobileexemptClean(String(decoding: data, as: UTF8.self))) else {
            fail("无法整理采集结果。")
            return
        }
        status = nil
        result = cleaned
        phase = .review
    }

    private struct CleanInput: Encodable {
        let obs: [CaptureObservation]
        let rules: [ExemptionRule]
        let serverHosts: [String]
    }

    private func request(_ operation: CaptureMessage.Operation, id: String, vpn: VPNController,
                         timeout: Duration = .seconds(2)) async -> CaptureStatus? {
        let outcome = await vpn.providerRequest(CaptureMessage.encode(operation, id: id), timeout: timeout)
        return CaptureStatus.decode(outcome.data)
    }
}

extension ExemptionCopy {
    /// The text of a risk flag; `detail` is the look-alike or typo target, or the model's strongest feature.
    static func risk(_ flag: CaptureCandidate.Flag) -> String {
        switch flag.code {
        case "dga":
            let why: String
            switch flag.detail {
            case "entropy": why = "字符分布接近随机"
            case "bigramNLL", "trigramNLL", "rareBigrams": why = "字符组合罕见"
            case "digitRatio", "digitSwitches": why = "数字与字母混杂"
            case "length": why = "名称过长"
            default: why = "看起来像随机生成"
            }
            return "像随机生成的域名（\(why)）"
        case "lookalike":
            if let target = flag.detail, !target.isEmpty { return "疑似仿冒 \(target)" }
            return "混用了不同文字的字母，疑似仿冒"
        case "typo":
            return "与 \(flag.detail ?? "知名网站") 只差一个字符，疑似仿冒"
        case "tracker":
            return "广告、统计或追踪服务"
        case "dynamic":
            return "动态域名或免费托管，任何人都能注册"
        case "shape":
            return "名称结构异常"
        default:
            return "存在风险"
        }
    }

    /// The text of a caution flag.
    static func caution(_ code: String) -> String? {
        switch code {
        case "oneOff": "只在一瞬间出现，可能是网页附带的第三方内容"
        case "background": "采集前就在后台持续访问，可能与你的操作无关"
        case "system": "系统或平台的后台服务"
        case "noEffect": "应用自己解析域名，例外规则可能不生效"
        case "exactOnly": "多人共用的托管服务，只能添加这个具体域名"
        default: nil
        }
    }

    /// Why a candidate can never be added.
    static func hard(_ code: String) -> String {
        if code == "carveOut" { return "公共 DNS、STUN 或查询 IP 的服务，不能设为例外。" }
        return ExemptionCheck.Code(rawValue: code).flatMap(reason) ?? "不能设为例外。"
    }

    /// The section titles of the review sheet, in order.
    static let sections: [(key: String, title: String)] = [
        ("suggested", "建议添加"),
        ("other", "其他"),
        ("system", "系统与后台"),
        ("blocked", "不可添加"),
    ]
}
