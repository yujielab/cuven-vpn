import SwiftUI

// A compliant app as far as the privacy gate's source checks go. print("in a comment") is not a call.
enum AppAppearance: String {
    case system, light, dark
    static let storageKey = "cuven.appearance"
}

struct AppearancePicker: View {
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system

    var body: some View {
        Text("print(\"inside a string\") and dump(x)")
    }
}
