import Foundation

/// Where the registration of a multi-device code stands (SPEC5 §12.5): the scanner's card
/// (`DeviceRegistrationOverlay`) shows it in place of the scan controls.
enum DeviceRegistrationPhase: Equatable {
    case registering(codeName: String?)
    case registered(device: String, unchanged: Bool)
    case failed(message: String)
    case cancelled

    var isRunning: Bool { if case .registering = self { true } else { false } }

    /// The card's title, which VoiceOver also announces when the phase changes. The code's and the
    /// device's names are server names: one that reads like an address is hidden while the screen
    /// is recorded or mirrored, as everywhere else (DESIGN13 H3).
    func title(_ redaction: RedactionPolicy) -> String {
        switch self {
        case .registering(nil): "正在登记设备…"
        case .registering(let name?): "正在登记到 \(redaction.serverName(name))…"
        case .registered(let device, false): "已登记为 \(redaction.serverName(device))"
        case .registered(let device, true): "此设备已登记为 \(redaction.serverName(device))"
        case .failed: "登记失败"
        case .cancelled: "已取消登记"
        }
    }
}
