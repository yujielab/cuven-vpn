import Foundation

// 本机加固 in the app (DESIGN13 H2–H4) as plain values, so the rules are tested without UIKit:
// when the privacy cover shows (`PrivacyCoverWindow`), what is hidden while the screen is
// recorded or mirrored (`Redaction`), and how 「拷贝」 hands text to the pasteboard. Foundation
// only.

/// D13-H2: one cover per scene, shown from the moment the scene stops being active (the app
/// switcher, Control Center, Notification Center, a system alert) until it is active again.
/// iOS takes the app switcher's snapshot in between, so it only ever sees the cover; alerts,
/// dialogs, menus and sheets of the scene lie under it.
enum PrivacyCoverPhase: Equatable, Sendable {
    case uncovered
    case covered

    enum Event: Equatable, Sendable {
        case didActivate, willDeactivate, didEnterBackground, willEnterForeground
    }

    /// Only becoming active uncovers: returning from the background passes through inactive, and
    /// the cover stays until the scene is active.
    func next(_ event: Event) -> PrivacyCoverPhase {
        event == .didActivate ? .uncovered : .covered
    }
}

/// D13-H3: while the scene is recorded, mirrored or shown over AirPlay (`isSceneCaptured`), the
/// camera preview, the server's address, port and certificate, tunnel addresses and domains are
/// hidden. 「仍然显示」 shows them for the rest of this capture only: the next capture starts
/// hidden again. A view outside any scope hides while captured (fail closed).
struct RedactionPolicy: Equatable, Sendable {
    var captured: Bool
    /// The user chose 「仍然显示」 during this capture.
    var revealed: Bool

    init(captured: Bool, revealed: Bool = false) {
        self.captured = captured
        self.revealed = captured && revealed
    }

    var hides: Bool { captured && !revealed }

    /// The capture state changed: when it ends, a later capture starts hidden again.
    func capture(_ captured: Bool) -> RedactionPolicy {
        RedactionPolicy(captured: captured, revealed: captured && self.captured && revealed)
    }

    /// 「仍然显示」: only meaningful while captured.
    func revealing() -> RedactionPolicy {
        RedactionPolicy(captured: captured, revealed: true)
    }

    static let hiddenValue = "已隐藏"
    static let hiddenName = "名称已隐藏"
    static let hiddenDomain = "域名已隐藏"

    /// An address, port, certificate fingerprint or tunnel address as shown now.
    func value(_ text: String) -> String { hides ? Self.hiddenValue : text }

    /// A domain as shown now.
    func domain(_ text: String) -> String { hides ? Self.hiddenDomain : text }

    /// A server's name as shown now: hidden only when it reads like an address (a code's name is
    /// the owner's label, but a share link may carry the host as its name).
    func serverName(_ name: String) -> String {
        hides && AddressText.looksLikeAddress(name) ? Self.hiddenName : name
    }
}

/// Whether a piece of text carries a network address: an IPv4 or IPv6 literal, or a host name
/// of at least two labels whose last label is alphabetic (`relay.example.com`, `home.lan`,
/// `例子.中国`), with or without a port, also followed by a device's number (a multi-device code
/// names its devices `<code>.<n>`, so a code named `203.0.113.5` registers `203.0.113.5.1`).
/// Labels such as 「home」, 「home.1」, 「HK-01」, 「东京 2」 or 「v1.2」 do not.
enum AddressText {
    static func looksLikeAddress(_ text: String) -> Bool {
        tokens(text).contains { token in
            isAddress(token) || withoutDeviceNumber(token).map(isAddress) == true
        }
    }

    private static func isAddress(_ token: Substring) -> Bool {
        isIPv4(token) || isIPv6(token) || isHostName(token)
    }

    /// `203.0.113.5` of `203.0.113.5.1`: the token without a trailing `.<n>` of 1–3 digits.
    private static func withoutDeviceNumber(_ token: Substring) -> Substring? {
        guard let dot = token.lastIndex(of: "."), dot > token.startIndex else { return nil }
        let number = token[token.index(after: dot)...]
        guard (1...3).contains(number.count), number.allSatisfy(\.isASCIIDigit) else { return nil }
        return token[..<dot]
    }

    private static let separators = CharacterSet.whitespacesAndNewlines
        .union(CharacterSet(charactersIn: ",;|/\\()[]{}<>@#\"'，；、（）【】｜：「」"))

    static func tokens(_ text: String) -> [Substring] {
        text.split { character in
            character.unicodeScalars.allSatisfy { separators.contains($0) }
        }
    }

    /// `1.2.3.4` or `1.2.3.4:443`.
    static func isIPv4(_ token: Substring) -> Bool {
        let host = stripPort(token)
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            !part.isEmpty && part.count <= 3 && part.allSatisfy(\.isASCIIDigit) && (Int(part) ?? 256) <= 255
        }
    }

    /// Hex groups and colons (dots for an embedded IPv4), compressed with `::` or written out in
    /// full, and an optional `%zone`: `2001:db8::1`, `::1`, `fe80::1%en0`. A time such as
    /// `12:30:45` is not one.
    static func isIPv6(_ token: Substring) -> Bool {
        let address = token.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first ?? token
        let colons = address.filter { $0 == ":" }.count
        let embedsIPv4 = address.contains(".")
        guard address.contains("::") || colons == 7 || (colons == 6 && embedsIPv4) else { return false }
        return colons <= 7 && address.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "." }
    }

    /// `relay.example.com`, `relay.example.com.`, `relay.example.com:443`, `xn--fiqs8s.xn--fiqz9s`.
    static func isHostName(_ token: Substring) -> Bool {
        var host = stripPort(token)
        if host.hasSuffix(".") { host = host.dropLast() }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, let last = labels.last else { return false }
        let validLabels = labels.allSatisfy { label in
            !label.isEmpty && label.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }
        let alphabeticTop = last.count >= 2 && (last.allSatisfy(\.isLetter) || last.lowercased().hasPrefix("xn--"))
        return validLabels && alphabeticTop
    }

    /// Drops a trailing `:port` (digits only).
    private static func stripPort(_ token: Substring) -> Substring {
        guard let colon = token.lastIndex(of: ":"), token.firstIndex(of: ":") == colon else { return token }
        let port = token[token.index(after: colon)...]
        guard !port.isEmpty, port.count <= 5, port.allSatisfy(\.isASCIIDigit) else { return token }
        return token[..<colon]
    }
}

private extension Character {
    var isASCIIDigit: Bool { isASCII && isNumber }
}

/// D13-H4: 「拷贝」 puts text on this device's pasteboard only (never Universal Clipboard) and
/// it is gone after 10 minutes. Text views never allow selection, so a value cannot reach the
/// synced pasteboard through the system's Copy menu either.
struct LocalCopy: Equatable, Sendable {
    static let lifetime: TimeInterval = 600

    let text: String
    let expires: Date

    init(_ text: String, now: Date = Date()) {
        self.text = text
        expires = now.addingTimeInterval(Self.lifetime)
    }

    /// The menu section's title.
    static let note = "只留在本机，10 分钟后清除"
    /// What VoiceOver says after a copy.
    static let announcement = "已拷贝，只留在本机，10 分钟后清除"
}
