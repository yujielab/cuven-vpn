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
            text: "速率、流量、延迟和隧道扩展的内存用量由隧道扩展在内存中计算，只在你打开「诊断与安全」的「监控」「诊断」或「扩展资源」时传给应用，断开连接后清零，不离开设备。只有 iOS 拒绝应用与隧道扩展直接通信时（签名问题，见「诊断」），统计才经本机钥匙串中的一个加密临时项转交（统计中转）：只在「监控」打开时写入，读取后、离开「监控」时和隧道停止时删除，只有本应用 VPN 配置中的随机密钥能解开。其中只含直接通信时同样的统计（计数、时长、往返时间、连接阶段、协议和密钥交换算法、保护状态（含 DNS 的实际去向）、隧道扩展的内存用量，以及每次启动隧道时随机生成的会话编号），另加扩展版本号、扩展收到请求的方式和用于校验的随机编号、序号与时间，没有网站、地址或密钥。"
        ),
        Statement(
            title: "测速",
            text: "测速只在你滑动启动时运行：经 HTTPS 连接 Cloudflare 的测速服务（speed.cloudflare.com），并向 1.1.1.1 发送 1,000 个 DNS 查询，已连接时经隧道，未连接时直连。请求不带 Cookie、缓存或任何标识信息；Cloudflare 能看到中继的地址（直连时是你的地址）和测速流量。用量随网速而定，一次最多下载 200 MB、上传 100 MB，低数据模式下为 50 MB 和 25 MB。结果只在内存中，不保存也不记录。"
        ),
        Statement(
            title: "到中继的测速",
            text: "经 Cuven Solomon 的 HTTPS 中继连接时，测速先测手机到中继这一段。它只连接你扫描的服务器：经隧道发往它的 HTTPS 端口，用二维码中的密钥认证并核对证书指纹，最多再用 300 MB（低数据模式下 75 MB），结果只在内存中。中继只在内存中按密钥记录最近一小时的测速用量，用来限制每小时 2 GB，不写日志也不保存。"
        ),
        Statement(
            title: "应用自己会联系谁",
            text: "你扫描的服务器（隧道、设备登记和到中继的测速）；所选的 DNS 服务（经隧道）；Cloudflare（仅在你滑动启动测速时）；模块来源 GitHub（仅在你轻点「检查更新」或「下载并评测」时）。它们能看到连接的 IP 地址和时间。未连接 VPN 时，以及建立隧道前解析服务器的域名时，域名查询交给当前网络的 DNS。开启例外网络时，例外域名在隧道外解析：先交给当前网络的 DNS，失败时以明文直接询问所选 DNS 服务；例外网站由隧道扩展直接连接。除此之外，应用不联系任何服务器。"
        ),
        Statement(
            title: "模块更新",
            text: "只在你在「诊断与安全 › 模型」轻点「检查更新」或「下载并评测」时联网：从 GitHub（raw.githubusercontent.com，以后改为项目所有者的 Cloudflare R2）下载签名的索引和数据包，没有后台或自动检查。请求使用临时会话和通用 User-Agent，连接 VPN 时经隧道，不带设备或用户信息。下载的只有签名的数据（模型权重、名单和参数），从不下载代码；签名、校验和、序号或边界不符的都会被拒绝。"
        ),
        Statement(
            title: "模块保存在哪里",
            text: "应用在 Application Support/Modules 保存最近接受的索引、下载的数据包、启用状态和更新记录（只有模块、版本和时间）；这些文件使用完全数据保护（锁屏后不可读），不进入设备备份。隧道扩展通过钥匙串中的一项取得已启用的模块，每次连接前重新校验；扩展记住它用过的最新索引序号，比它旧的模块数据整体改用内置版本；这一项被改动，扩展也只会使用曾由所有者签名、通过边界和必需用例且不旧于这个序号的版本，或回落到内置版本，从不运行未签名的数据。「恢复内置版本」或更新记录中的「撤销」可随时回退；内置版本始终编译在应用中。"
        ),
        Statement(
            title: "状态通知在本机生成",
            text: "开启「通知」后，提醒由本机的隧道扩展生成，不经过推送服务或任何服务器。通知只含固定的通用文字，不含服务器地址、名称或密钥。"
        ),
        Statement(
            title: "本机保存的内容",
            text: "系统 VPN 配置（服务器地址、端口、证书校验方式、开关，以及统计中转的随机密钥和它的生成时间）、钥匙串中的连接密钥，以及外观、通知等界面偏好。例外网络的规则保存在应用的偏好设置、系统 VPN 配置和隧道扩展的缓存中，不随二维码分享。智能模式另保存两种协议各自的连接成功和失败计数，不含地址、时间或访问的网站。开启通知后，隧道扩展另记录几类提醒最近一次的发送时间（24 小时后删除）和最近一小时内最多 4 次提醒的时间（1 小时后删除），只用来限制提醒频率。隧道扩展另在它自己的偏好设置里保存它用过的最新模块索引序号（只是一个数字，用来拒绝旧的模块数据，保留到卸载应用）。卸载应用不会删除钥匙串中的密钥，请先用「删除配置和密钥」；设备备份包含偏好设置文件（含例外规则）。可在「诊断与安全 › 诊断 › 本机保存的内容」核对实际保存了什么。"
        ),
        Statement(
            title: "密钥",
            text: "单设备二维码的私钥、预共享密钥和封装密钥来自二维码；多设备二维码的私钥由本机生成，预共享密钥和封装密钥在登记时由服务器加密下发。它们保存在钥匙串，界面从不显示。「删除配置和密钥」会删除本应用保存的全部密钥，包括本机生成的设备密钥。"
        ),
        Statement(
            title: "本机加固",
            text: "应用不在前台、或被控制中心和通知中心盖住时，整个窗口（包括弹窗和面板）被遮盖，应用切换器里只看得到遮盖画面。录屏、镜像或隔空播放时，扫码画面、服务器地址、端口、证书指纹、隧道地址和域名被隐藏；需要时可点「仍然显示」，只对这次录制有效。服务器地址、证书指纹和隧道地址只能长按后「拷贝」，「复制诊断信息」和扩展资源的「拷贝」也一样：只留在本机剪贴板，不经通用剪贴板同步，10 分钟后清除。应用不接受第三方键盘。应用和隧道扩展各带一份隐私清单（不追踪、不收集数据），重签安装时系统不检查它，它只是一份可核对的声明。iOS 没有阻止静态截屏的公开接口。"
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
