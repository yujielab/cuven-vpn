import Foundation

// 设置 › 通用 › 实验性功能 (ROADMAP16 decision 30, D-05): the catalogue the core lists
// (`ExperimentalList`, core/mobile/experimental.go) and the pure rules of the page. Foundation
// only, so the Linux XCTests run it (Tests/ExperimentalTests.swift).

/// One feature of the page, decoded from the core's JSON.
struct ExperimentalFeature: Decodable, Equatable, Identifiable, Sendable {
    /// Stable: saved in the configuration and passed back to the extension.
    let id: String
    let title: String
    /// One line under the title.
    let detail: String
    /// The ⓘ text: what it does, what it costs and what it does not do.
    let info: String
    /// What it keeps, and that it keeps it in memory only.
    let memory: String
    /// 连接, 隐私 or 诊断.
    let section: String
    /// Condition keys: "cuven" (Cuven Solomon), "smart" (智能模式), "https3" or "rawudp" (its carrier).
    let requires: [String]
    /// The negotiation bit the relay must grant, or -1.
    let relayBit: Int
    /// Blocks traffic rather than fall back; never part of 对比测试.
    let failsClosed: Bool
    /// 对比测试 may alternate it against today's behaviour.
    let comparable: Bool
    /// Carried by a field of its own in the configuration (报文大小整形).
    let profile: Bool

    /// The relay has to support it.
    var needsRelay: Bool { relayBit >= 0 }

    /// The ⓘ popover: the explanation, then what stays in memory.
    var infoText: String {
        var text = info
        if needsRelay && !info.contains("需要服务器支持") {
            text += failsClosed ? "需要服务器支持，服务器未开启时无法连接。" : "需要服务器支持，服务器未开启时保持现状。"
        }
        return text + "\n\n" + memory
    }
}

enum ExperimentalCatalog {
    /// The page's sections, in order; a section the app does not know yet goes last.
    static let sectionOrder = ["连接", "隐私", "诊断"]

    struct Section: Equatable {
        let title: String
        let features: [ExperimentalFeature]
    }

    /// The features of `json`, in the core's order. Malformed JSON lists nothing: the page then
    /// shows only its empty state, never a switch it cannot explain.
    static func decode(_ json: String) -> [ExperimentalFeature] {
        (try? JSONDecoder().decode([ExperimentalFeature].self, from: Data(json.utf8))) ?? []
    }

    /// The features by section: known sections in `sectionOrder`, then the others in order of
    /// first appearance. Empty sections are left out.
    static func sections(_ features: [ExperimentalFeature]) -> [Section] {
        var titles = sectionOrder
        for feature in features where !titles.contains(feature.section) {
            titles.append(feature.section)
        }
        return titles.compactMap { title in
            let members = features.filter { $0.section == title }
            return members.isEmpty ? nil : Section(title: title, features: members)
        }
    }

    /// The configuration a feature's requirements are checked against: the draft the rows edit.
    struct Configuration: Equatable, Sendable {
        var transport: VPNTransport?
        var smartMode: Bool
        /// The server code requires the HTTPS/3 carrier (smart mode always uses it).
        var https3 = false
        /// 高安全模式: no 对比测试 arm.
        var highSecurity = false

        init(transport: VPNTransport?, smartMode: Bool, https3: Bool = false, highSecurity: Bool = false) {
            self.transport = transport
            self.smartMode = smartMode
            self.https3 = https3
            self.highSecurity = highSecurity
        }

        init(profile: VPNProfile) {
            self.init(transport: profile.transport, smartMode: profile.smartMode, https3: profile.https3Camouflage,
                      highSecurity: profile.highSecurity)
        }

        var conditions: Set<String> {
            Set(ExperimentalStart.conditions(transport: transport, smartMode: smartMode, https3: https3,
                                             highSecurity: highSecurity))
        }
    }

    /// Why `feature` cannot be on with `configuration` (「需要 Cuven Solomon 和智能模式。」), or nil.
    /// An unknown requirement keeps the feature unavailable: a newer core may need something this
    /// app cannot check.
    static func unavailableReason(_ feature: ExperimentalFeature, in configuration: Configuration) -> String? {
        let met = configuration.conditions
        var missing: [String] = []
        for need in feature.requires {
            let name: String
            switch need {
            case "cuven": name = "Cuven Solomon"
            case "smart": name = "智能模式"
            case "https3": name = "HTTPS/3 通道"
            case "rawudp": name = "UDP 通道"
            default: return "需要更新应用。"
            }
            if !met.contains(need) && !missing.contains(name) { missing.append(name) }
        }
        // Cuven Solomon is implied by its carriers.
        if missing.count > 1, missing.contains("Cuven Solomon"),
           missing.contains("HTTPS/3 通道") || missing.contains("UDP 通道") {
            missing.removeAll { $0 == "Cuven Solomon" }
        }
        guard !missing.isEmpty else { return nil }
        // A Latin name is set off from the Chinese around it by spaces, never before 「。」.
        let names = missing.map { name in
            name.first?.isASCII == true ? " \(name) " : name
        }
        return ("需要" + names.joined(separator: "和") + "。").replacingOccurrences(of: " 。", with: "。")
    }

    /// How many switches of the page are on with `configuration`: a saved id the catalogue does not
    /// list (saved by a newer app) or whose requirements are not met is not counted, since the core
    /// leaves it off. `shaping` is the profile's own field, already made effective.
    static func onCount(_ features: [ExperimentalFeature], experiments: Set<String>, shaping: Bool,
                        in configuration: Configuration) -> Int {
        features.filter { feature in
            let on = feature.profile ? (feature.id == "shaping" && shaping) : experiments.contains(feature.id)
            return on && unavailableReason(feature, in: configuration) == nil
        }.count
    }

    /// The features 对比测试 can offer: comparable, never fail-closed, never carried by a profile field
    /// (arm B would be arm A), available with the saved configuration and not already on in it (arm A
    /// must be today's behaviour); none in 高安全模式.
    static func comparable(_ features: [ExperimentalFeature], saved: Configuration?,
                           savedOn: Set<String>) -> [ExperimentalFeature] {
        guard let saved, !saved.highSecurity else { return [] }
        return features.filter {
            $0.comparable && !$0.failsClosed && !$0.profile && !savedOn.contains($0.id)
                && unavailableReason($0, in: saved) == nil
        }
    }
}
