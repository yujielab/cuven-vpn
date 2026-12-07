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
    /// Conditions under which it is never on ("high" 高安全模式, "smart" 智能模式), and what the row
    /// says while one holds. Absent from an older core.
    let excludes: [String]?
    let locked: String?
    /// A picker's options, today's behaviour first (its id is ""); nil for a switch.
    let choices: [Choice]?
    /// On unless the saved list holds "-<id>" (TCP 加速, 快速恢复连接 in 标准, the owner's Solomon
    /// push); absent (an older core) means off unless saved.
    let defaultOn: Bool?
    /// For one choice of a picker offered to 对比测试 (`ExperimentalCatalog.candidates`): the ids of
    /// all the picker's choices, which exclude one another. Not part of the core's JSON.
    var alternatives: [String] = []

    struct Choice: Decodable, Equatable, Identifiable, Sendable {
        /// "" for today's behaviour, otherwise "<feature id>-<choice>", saved like a switch's id.
        let id: String
        let title: String
        /// The core's `armable`: false while the choice runs today's behaviour anyway (a gate not
        /// passed), so 对比测试 does not offer it; absent (an older core) counts as armable.
        let armable: Bool?

        init(id: String, title: String, armable: Bool? = nil) {
            self.id = id
            self.title = title
            self.armable = armable
        }

        var isArmable: Bool { armable ?? true }
    }

    private enum CodingKeys: String, CodingKey {
        case id, title, detail, info, memory, section, requires, relayBit, failsClosed, comparable, profile
        case excludes, locked, choices, defaultOn
    }

    init(id: String, title: String, detail: String, info: String, memory: String, section: String,
         requires: [String], relayBit: Int, failsClosed: Bool, comparable: Bool, profile: Bool,
         excludes: [String]? = nil, locked: String? = nil, choices: [Choice]? = nil, alternatives: [String] = [],
         defaultOn: Bool? = nil) {
        self.defaultOn = defaultOn
        self.id = id
        self.title = title
        self.detail = detail
        self.info = info
        self.memory = memory
        self.section = section
        self.requires = requires
        self.relayBit = relayBit
        self.failsClosed = failsClosed
        self.comparable = comparable
        self.profile = profile
        self.excludes = excludes
        self.locked = locked
        self.choices = choices
        self.alternatives = alternatives
    }

    /// A picker rather than a switch.
    var isPicker: Bool { choices != nil }

    /// The ids of a picker's choices other than today's behaviour.
    var choiceIDs: [String] { (choices ?? []).map(\.id).filter { !$0.isEmpty } }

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
        /// A second profile is configured (automatic fallback or a smart pair).
        var fallback = false

        init(transport: VPNTransport?, smartMode: Bool, https3: Bool = false, highSecurity: Bool = false,
             fallback: Bool = false) {
            self.transport = transport
            self.smartMode = smartMode
            self.https3 = https3
            self.highSecurity = highSecurity
            self.fallback = fallback
        }

        init(profile: VPNProfile, fallback: Bool = false) {
            self.init(transport: profile.transport, smartMode: profile.smartMode, https3: profile.https3Camouflage,
                      highSecurity: profile.highSecurity, fallback: fallback)
        }

        var conditions: Set<String> {
            Set(ExperimentalStart.conditions(transport: transport, smartMode: smartMode, https3: https3,
                                             highSecurity: highSecurity) + (fallback ? ["fallback"] : []))
        }
    }

    /// Why `feature` cannot be on with `configuration` (「需要 Cuven Solomon 和智能模式。」), or nil.
    /// An unknown requirement keeps the feature unavailable: a newer core may need something this
    /// app cannot check.
    static func unavailableReason(_ feature: ExperimentalFeature, in configuration: Configuration) -> String? {
        let met = configuration.conditions
        var missing: [String] = []
        // A mode that rules the feature out says so first: no other change would make it available.
        if let excludes = feature.excludes, excludes.contains(where: met.contains) {
            if let locked = feature.locked, !locked.isEmpty { return locked }
            return "当前模式下不可用。"
        }
        for need in feature.requires {
            let name: String
            switch need {
            case "cuven": name = "Cuven Solomon"
            case "smart": name = "智能模式"
            case "https3": name = "HTTPS/3 通道"
            case "rawudp": name = "UDP 通道"
            case "hy2": name = "Hysteria 2"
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
            let on: Bool
            if feature.profile {
                on = feature.id == "shaping" && shaping
            } else if feature.isPicker {
                on = choice(feature, in: experiments) != nil
            } else {
                on = isOn(feature, in: experiments)
            }
            return on && unavailableReason(feature, in: configuration) == nil
        }.count
    }

    /// A switch's state in the saved list: its id; for a default-on switch, anything but "-<id>".
    static func isOn(_ feature: ExperimentalFeature, in experiments: Set<String>) -> Bool {
        if feature.defaultOn == true { return experiments.contains(feature.id) || !experiments.contains("-" + feature.id) }
        return experiments.contains(feature.id)
    }

    /// The saved list with `feature` turned `on`: a default-on switch saves "-<id>" when off and
    /// nothing when on; any other saves its id when on.
    static func setting(_ on: Bool, _ feature: ExperimentalFeature, in experiments: Set<String>) -> Set<String> {
        var experiments = experiments
        if feature.defaultOn == true {
            experiments.remove(feature.id)
            if on { experiments.remove("-" + feature.id) } else { experiments.insert("-" + feature.id) }
        } else if on {
            experiments.insert(feature.id)
        } else {
            experiments.remove(feature.id)
        }
        return experiments
    }

    /// The choice of `picker` that `ids` turn on: the one of its choice ids among them, or nil
    /// (today's behaviour) when there is none or more than one, as the core decides.
    static func choice(_ picker: ExperimentalFeature, in ids: Set<String>) -> String? {
        let chosen = picker.choiceIDs.filter(ids.contains)
        return chosen.count == 1 ? chosen[0] : nil
    }

    /// `ids` with `picker` set to `choice` ("" for today's behaviour): its other choices removed.
    static func choosing(_ choice: String, of picker: ExperimentalFeature, in ids: Set<String>) -> Set<String> {
        var result = ids.subtracting(picker.choiceIDs)
        if !choice.isEmpty, picker.choiceIDs.contains(choice) { result.insert(choice) }
        return result
    }

    /// What 对比测试 can compare: each switch, and each armable choice of a picker other than today's
    /// behaviour as a feature of its own (「隧道拥塞控制：BBRv3（实验性）」), whose arm B adds that
    /// choice's id.
    static func candidates(_ features: [ExperimentalFeature]) -> [ExperimentalFeature] {
        features.flatMap { feature -> [ExperimentalFeature] in
            guard let choices = feature.choices else { return [feature] }
            let ids = feature.choiceIDs
            // A choice that runs today's behaviour anyway would only measure "no difference".
            return choices.filter { !$0.id.isEmpty && $0.isArmable }.map { choice in
                ExperimentalFeature(
                    id: choice.id, title: "\(feature.title)：\(choice.title)", detail: feature.detail, info: feature.info,
                    memory: feature.memory, section: feature.section, requires: feature.requires,
                    relayBit: feature.relayBit, failsClosed: feature.failsClosed, comparable: feature.comparable,
                    profile: feature.profile, excludes: feature.excludes, locked: feature.locked, choices: nil,
                    alternatives: ids)
            }
        }
    }

    /// The features 对比测试 can offer (`candidates`): comparable, never fail-closed, never carried by
    /// a profile field (arm B would be arm A), available with the saved configuration and not already
    /// on in it, nor another choice of the same picker (arm A must be today's behaviour); none in
    /// 高安全模式.
    static func comparable(_ features: [ExperimentalFeature], saved: Configuration?,
                           savedOn: Set<String>) -> [ExperimentalFeature] {
        guard let saved, !saved.highSecurity else { return [] }
        return candidates(features).filter {
            $0.comparable && !$0.failsClosed && !$0.profile && !$0.conflicts(with: savedOn)
                && unavailableReason($0, in: saved) == nil
        }
    }
}

extension ExperimentalFeature {
    /// Whether saved ids `ids` already turn this feature on, or another choice of its picker.
    func conflicts(with ids: Set<String>) -> Bool {
        ids.contains(id) || alternatives.contains(where: ids.contains)
    }
}
