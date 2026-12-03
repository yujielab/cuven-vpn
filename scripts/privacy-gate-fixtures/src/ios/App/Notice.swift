import Foundation

/* A block comment /* nested */ with NSLog("x") and URLSession inside. */
struct Notice {
    private static let shownKey = "NoticeShown"

    func markShown() {
        UserDefaults.standard.set(true, forKey: Self.shownKey)
        UserDefaults.standard.removeObject(forKey: "PendingCredentialWipe")
    }

    var text: String {
        let count = 3
        return """
            \(count) notices; os_log("not code") \("nested \("strings")")
            """
    }

    var raw: String { #"print("raw")"# }
}
