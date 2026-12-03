import Foundation

/// Features of the tunnel core that change copy in the app (SPEC-UI §7.9). SPEC4 added the TCP
/// fallback carrier: Cuven Solomon starts on HTTP/3 and moves to TLS over TCP when the network
/// blocks or throttles UDP.
enum CoreFeatures {
    static let tcpFallback = true
    /// 追踪器拦截 and 隐私报告 (DESIGN13 §3.6): off until shield's core and the extension wiring land.
    static let trackerShield = false
}
