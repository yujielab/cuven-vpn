import Foundation

// Data presentation helpers. 监控's numbers, chart and rows now live with the page
// (Screens/Monitor/MonitorCards.swift); what stays here is shared with the speed test.

/// Spoken forms of the units the monitor uses, for VoiceOver.
enum SpokenUnit {
    static func spoken(_ unit: String?) -> String {
        guard let unit else { return "" }
        switch unit {
        case "B/s": return "字节每秒"
        case "KB/s": return "千字节每秒"
        case "MB/s": return "兆字节每秒"
        case "GB/s": return "吉字节每秒"
        case "B": return "字节"
        case "KB": return "千字节"
        case "MB": return "兆字节"
        case "GB": return "吉字节"
        case "TB": return "太字节"
        case "ms": return "毫秒"
        case "%": return "百分比"
        default: return unit
        }
    }
}
