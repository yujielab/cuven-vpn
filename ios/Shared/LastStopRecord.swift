import Foundation

/// How the tunnel's last start or session ended, for 诊断 (the owner's field bug: a start iOS ended
/// with no error left nothing to read). The extension writes one record: 「启动中」 when a start
/// begins, replaced by 已连接, 启动失败 with the TunnelFailure code, or 已停止 with iOS's
/// NEProviderStopReason. A start iOS ends without reporting (its start limit, a crash, memory) so
/// stays 「启动中」. No address, name, key or traffic: an event, a number and the minute.
struct LastStopRecord: Codable, Equatable, Sendable {
    enum Event: String, Codable, Sendable {
        case starting, connected, startFailed, stopped
    }

    static let version = 1
    var v = Self.version
    var event: Event
    /// TunnelFailure's code for `startFailed`, NEProviderStopReason's raw value for `stopped`, else 0.
    var code: Int
    /// Minutes since 1970.
    var minute: Int64
    /// This start read its configuration from the keychain mirror (ConfigurationMirror); nil when not.
    var fromMirror: Bool?

    init(event: Event, code: Int = 0, at date: Date) {
        self.event = event
        self.code = code
        minute = Int64(date.timeIntervalSince1970 / 60)
    }

    var date: Date { Date(timeIntervalSince1970: TimeInterval(minute) * 60) }

    var encoded: Data? { try? JSONEncoder().encode(self) }

    /// A stored record, or nil when malformed, of another version or larger than expected.
    static func decode(_ data: Data) -> LastStopRecord? {
        guard data.count <= 256, let record = try? JSONDecoder().decode(Self.self, from: data),
              record.v == version else { return nil }
        return record
    }

    /// 诊断's 「上次结束」 value. `tunnelRunning`: a `starting` record of the running start is not an
    /// ending yet.
    func text(tunnelRunning: Bool, time: String) -> String? {
        switch event {
        case .starting:
            return tunnelRunning ? nil : "启动中被 iOS 结束，扩展未能报告原因（超时、崩溃或内存不足）· \(time)"
        case .connected:
            return "上次启动成功 · \(time)"
        case .startFailed:
            return "启动失败：\(Self.failureText(code))（代码 \(code)）· \(time)"
        case .stopped:
            return "已停止（\(Self.stopReason(code))）· \(time)"
        }
    }

    /// The connection card's reason when iOS reports none (fetchLastDisconnectError nil): only for a
    /// record of the last few minutes, and never for a start that connected.
    func cardText(now: Date) -> String? {
        guard now.timeIntervalSince(date) < 6 * 60 else { return nil }
        switch event {
        case .starting: return "iOS 在连接时结束了 VPN。请重试。"
        case .startFailed: return Self.plainFailureText(code)
        case .stopped: return "iOS 停止了 VPN（\(Self.stopReason(code))）。"
        case .connected: return nil
        }
    }

    /// What 主屏幕 and the extension's error say for a TunnelFailure code (APP.md's copy rules): plain words and
    /// what to do. 诊断 keeps `failureText`.
    static func plainFailureText(_ code: Int) -> String {
        switch code {
        case 1, 8: "这台服务器的设置没有生效。请重新扫描二维码。"
        case 2: "找不到服务器。请检查网络后重试。"
        case 3: "连不上服务器。请检查网络，或联系服务器管理员。"
        case 4: "iOS 没有接受 VPN 设置。请重试。"
        case 5: "连接已断开。请重新连接。"
        case 7: "连接已取消。"
        case 9: "读不到连接密钥。请在「其它 › 关于 › 诊断」查看原因。"
        default: "连接出错。请重新连接。"
        }
    }

    /// The extension's TunnelFailure by code, for 诊断.
    static func failureText(_ code: Int) -> String {
        switch code {
        case 1: "VPN 配置无效，请在 Cuven Solomon 中重新保存。"
        case 2: "无法解析 VPN 服务器地址。"
        case 3: "无法连接 VPN 服务器，请检查地址、凭据和服务端配置。"
        case 4: "无法应用系统 VPN 路由或 DNS 设置。"
        case 5: "VPN 连接已断开，且无法恢复。"
        case 6: "隧道核心返回了无效的数据包。"
        case 7: "VPN 连接已取消。"
        case 8: "系统 VPN 路由配置与所选的安全设置不一致，请在 Cuven Solomon 中重新保存。"
        case 9: "隧道扩展读不到钥匙串中的连接密钥。"
        default: "隧道错误。"
        }
    }

    /// NEProviderStopReason by raw value (iOS's numbering), in words.
    static func stopReason(_ code: Int) -> String {
        switch code {
        case 0: "未说明"
        case 1: "用户断开"
        case 2: "提供者失败"
        case 3: "无可用网络"
        case 4: "网络变化无法恢复"
        case 5: "提供者被停用"
        case 6: "认证被取消"
        case 7: "配置失败"
        case 8: "空闲超时"
        case 9: "配置被停用"
        case 10: "配置被删除"
        case 11: "被其他 VPN 取代"
        case 12: "用户注销"
        case 13: "切换用户"
        case 14: "连接失败"
        case 15: "设备休眠"
        case 16: "应用更新"
        case 17: "系统内部错误"
        default: "原因 \(code)"
        }
    }
}
