import SwiftUI

/// 设置 › 通用 › 隐私说明 (DESIGN-UI §2.4.4, SPEC-UI §9.1, SPEC11 §2.2): what Cuven Solomon keeps on the
/// device, what it never collects, and what others can still see, as one card of statements (no
/// floating card per row, VISUAL11 M5). The copy claims no more than README.
struct PrivacyView: View {
    private struct Statement: Identifiable {
        let title: String
        let text: String
        var id: String { title }
    }

    private static let statements: [Statement] = [
        Statement(
            title: "不收集数据",
            text: "Cuven Solomon 没有账号、分析、遥测、广告或推送服务，也不连接任何 Cuven Solomon 运营的服务器。"
        ),
        Statement(
            title: "监控数据只在本机",
            text: "速率、流量和延迟由隧道扩展在内存中计算，只在你打开「连接」或「监控」时传给应用，断开连接后清零，不离开设备。只有 iOS 拒绝应用与隧道扩展直接通信时（签名问题，见「诊断」），统计才经本机钥匙串中的一个加密临时项转交（统计中转）：只在「监控」打开时写入，读取后、离开「监控」时和隧道停止时删除，只有本应用 VPN 配置中的随机密钥能解开。其中只含直接通信时同样的统计（计数、时长、往返时间、连接阶段、协议和密钥交换算法、保护状态，以及每次启动隧道时随机生成的会话编号），另加扩展版本号、扩展收到请求的方式和用于校验的随机编号、序号与时间，没有网站、地址或密钥。"
        ),
        Statement(
            title: "状态通知在本机生成",
            text: "开启「通知」后，提醒由本机的隧道扩展生成，不经过推送服务或任何服务器。通知只含固定的通用文字，不含服务器地址、名称或密钥。"
        ),
        Statement(
            title: "本机保存的内容",
            text: "系统 VPN 配置（服务器地址、端口、证书校验方式、开关，以及统计中转的随机密钥和它的生成时间）、钥匙串中的连接密钥，以及外观、通知等界面偏好。智能模式另保存两种协议各自的连接成功和失败计数，不含地址、时间或访问的网站。开启通知后，隧道扩展另记录几类提醒最近一次的发送时间（24 小时后删除）和最近一小时内最多 4 次提醒的时间（1 小时后删除），只用来限制提醒频率。"
        ),
        Statement(
            title: "密钥",
            text: "单设备二维码的私钥、预共享密钥和封装密钥来自二维码；多设备二维码的私钥由本机生成，预共享密钥和封装密钥在登记时由服务器加密下发。它们保存在钥匙串，界面从不显示。「删除配置和密钥」会删除全部密钥，包括本机生成的设备密钥。"
        ),
        Statement(
            title: "相机与照片",
            text: "扫描的图像只在本机识别，不保存也不上传。照片经系统照片选择器读取，不需要相册权限。"
        ),
        Statement(
            title: "服务器能看到什么",
            text: "你的流量经过你扫描的服务器，由部署它的人运营。一键部署的中继日志不记录密钥和客户端地址，但服务器能看到流量的去向。所选 DNS 服务（默认 Cloudflare）能看到 DNS 查询。"
        ),
        Statement(
            title: "网络仍能观察到的信息",
            text: "接入网络能看到服务器的 IP 地址和端口、连接时间、流量时序、包数和总量；填充只隐藏单个报文的确切长度。服务器使用域名证书时，域名以明文出现在 TLS 握手中。"
        ),
    ]

    var body: some View {
        PanelPage("隐私说明", description: "Cuven Solomon 不运营服务器，也不收集任何数据。下面列出本机保存了什么，以及其他人仍能看到什么。") {
            PanelCard {
                ForEach(Self.statements) { statement in
                    VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing + 2) {
                        Text(statement.title)
                            .font(.body.weight(.medium))
                            .foregroundStyle(CuvenColor.panelText)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityAddTraits(.isHeader)
                        Text(statement.text)
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .lineSpacing(Space.hair)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.vertical, PanelMetrics.rowPaddingDouble + 2)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .panelRow()
                }
            }
        }
    }
}
