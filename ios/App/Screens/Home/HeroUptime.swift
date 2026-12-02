import Foundation
import NetworkExtension

/// The uptime of the current connection: 「H:MM:SS」, or 「N 天 H:MM:SS」 past 24 hours.
enum HeroUptime {
    /// Seconds since iOS reported the session connected, or nil when not connected.
    @MainActor
    static func seconds(vpn: VPNController, now: Date) -> Int? {
        guard vpn.status == .connected, let since = vpn.connectedDate else { return nil }
        return max(0, Int(now.timeIntervalSince(since)))
    }

    static func text(seconds: Int) -> String {
        let total = max(0, seconds)
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let minutes = (total % 3_600) / 60
        let secs = total % 60
        let clock = "\(hours):\(twoDigits(minutes)):\(twoDigits(secs))"
        return days > 0 ? "\(days) 天 \(clock)" : clock
    }

    private static func twoDigits(_ value: Int) -> String {
        value < 10 ? "0\(value)" : "\(value)"
    }
}
