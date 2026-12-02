import Foundation

/// The advisory risk of one 例外网络 rule (mobileexempt.Risk, DESIGN12 U2): flags that warn and never
/// block, and whether the random-name check could run. Foundation only, so the Linux XCTests decode it.
struct ExemptionRisk: Decodable, Equatable, Sendable {
    struct Flag: Decodable, Equatable, Sendable {
        let code: String
        let detail: String?
    }

    let flags: [Flag]
    let modelUnavailable: Bool

    static let none = ExemptionRisk(flags: [], modelUnavailable: false)

    /// Shown once on the page when the random-name check could not run.
    static let unavailableText = "随机域名检查不可用"

    init(flags: [Flag], modelUnavailable: Bool) {
        self.flags = flags
        self.modelUnavailable = modelUnavailable
    }

    init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        flags = try values.decodeIfPresent([Flag].self, forKey: .flags) ?? []
        modelUnavailable = try values.decodeIfPresent(Bool.self, forKey: .modelUnavailable) ?? false
    }

    private enum CodingKeys: String, CodingKey { case flags, modelUnavailable }

    /// Malformed JSON warns about nothing.
    static func decode(_ json: String) -> ExemptionRisk {
        (try? JSONDecoder().decode(Self.self, from: Data(json.utf8))) ?? .none
    }

    var risky: Bool { !flags.isEmpty }
}
