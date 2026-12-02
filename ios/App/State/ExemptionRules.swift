import CuvenEnroll
import Foundation

// 例外网络 rules on the app side. The checks themselves are the core's (core/exempt/names through the
// gomobile package `mobileexempt`), so the app and the tunnel extension always agree on what a rule may
// name. This file maps the core's verdict codes to Chinese text and decodes its JSON.

/// The core's verdict on one rule as the user typed it.
struct ExemptionCheck: Equatable {
    enum Code: String, CaseIterable {
        case ok, invalid, ipLiteral, tooLong, tooDeep, specialUse, unknownTLD, publicSuffix
        case multiTenant, pathTenant, wildcardIP, resolverHost, stunHost, ipEcho, serverHost
    }

    /// The normalized name (lowercase A-labels); empty when the input is not a name.
    let domain: String
    /// The rule covers only `domain`, not its subdomains (a "*." prefix clears it).
    let exact: Bool
    let code: Code

    var allowed: Bool { code == .ok }
    var rule: ExemptionRule? { allowed ? ExemptionRule(domain: domain, exact: exact) : nil }

    /// Why a rule cannot be added; nil when it can.
    var reason: String? { ExemptionCopy.reason(code) }

    private struct Wire: Decodable {
        let domain: String
        let exact: Bool
        let code: String
    }

    /// Decodes the core's JSON; an unknown code counts as invalid.
    static func decode(_ json: String) -> ExemptionCheck {
        guard let wire = try? JSONDecoder().decode(Wire.self, from: Data(json.utf8)) else {
            return ExemptionCheck(domain: "", exact: false, code: .invalid)
        }
        return ExemptionCheck(domain: wire.domain, exact: wire.exact, code: Code(rawValue: wire.code) ?? .invalid)
    }
}

enum ExemptionCopy {
    /// One sentence per hard block. Exhaustive over `ExemptionCheck.Code`; `.ok` has none.
    static func reason(_ code: ExemptionCheck.Code) -> String? {
        switch code {
        case .ok: nil
        case .invalid: "不是有效的域名。"
        case .ipLiteral: "例外规则只能写域名，不能写 IP 地址。"
        case .tooLong: "域名太长。"
        case .tooDeep: "域名层级过多，看起来不正常。"
        case .specialUse: "这是本地或保留域名，不在公共互联网上。"
        case .unknownTLD: "这个顶级域名不存在。"
        case .publicSuffix: "范围太大：这是公共后缀，会让大量无关网站绕过 VPN。"
        case .multiTenant: "范围太大：这是多人共用的托管服务。请填写具体的子域名，并改为「仅此域名」。"
        case .pathTenant: "这个地址由多个用户按路径共用，不能设为例外。"
        case .wildcardIP: "这类域名可以指向任意地址（包括内网），不能设为例外。"
        case .resolverHost: "这是公共 DNS 服务。设为例外会让其他应用的 DNS 查询绕过 VPN。"
        case .stunHost: "这是 STUN 服务。设为例外会让网页通过 WebRTC 看到你的真实 IP。"
        case .ipEcho: "这是查询本机 IP 的服务。设为例外会暴露你的真实 IP。"
        case .serverHost: "这是 VPN 服务器自己的地址，不能设为例外。"
        }
    }

    /// How a rule's scope reads in lists.
    static func scope(_ rule: ExemptionRule) -> String {
        rule.exact ? "仅此域名" : "包含所有子域名"
    }
}

extension ExemptionRisk {
    /// The first warning, as a rule row's second line shows it.
    var headline: String? {
        flags.first.map { ExemptionCopy.risk(CaptureCandidate.Flag(code: $0.code, detail: $0.detail)) }
    }
}

/// The core's validator and canonicalization, for the app.
enum ExemptionValidator {
    /// Checks `input` (a name, a URL or "*.name") as a rule.
    static func check(_ input: String, exact: Bool, serverHosts: [String]) -> ExemptionCheck {
        ExemptionCheck.decode(MobileexemptCheck(input, exact, encode(serverHosts)))
    }

    /// The canonical form of `rules`: invalid ones dropped, duplicates and covered rules removed, sorted,
    /// at most 200.
    static func canonical(_ rules: [ExemptionRule], serverHosts: [String]) -> [ExemptionRule] {
        guard let data = try? JSONEncoder().encode(rules) else { return [] }
        let result = MobileexemptCanonical(String(decoding: data, as: UTF8.self), encode(serverHosts))
        return (try? JSONDecoder().decode([ExemptionRule].self, from: Data(result.utf8))) ?? []
    }

    /// The advisory risk of `input` as a rule: at manual entry and for saved rules.
    static func risk(_ input: String, exact: Bool) -> ExemptionRisk {
        ExemptionRisk.decode(MobileexemptRisk(input, exact))
    }

    private static func encode(_ hosts: [String]) -> String {
        guard let data = try? JSONEncoder().encode(hosts) else { return "[]" }
        return String(decoding: data, as: UTF8.self)
    }
}
