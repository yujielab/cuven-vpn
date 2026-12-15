import SwiftUI

/// 设置 › 关于 › 隐私说明 (DESIGN-UI §2.4.4, SPEC-UI §9.1): what the app keeps on the device, what it
/// never collects, and what others can still see, as one card of statements (no floating card per
/// row, VISUAL11 M5). Each shows a one-line summary and opens to its full text in place (APP.md copy
/// rules: details one tap away, never dropped). The copy claims no more than README.
struct PrivacyView: View {
    private struct Statement: Identifiable {
        let title: String
        /// One short line, always shown (APP.md copy rules).
        let summary: String
        /// The full statement, one tap away.
        let text: String
        var id: String { title }
    }

    @State private var expanded: Set<String> = []
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private static let statements: [Statement] = [
        Statement(
            title: "不收集数据",
            summary: "没有账号、分析、广告或推送，也不连接我们的服务器。",
            text: "Cuven Solomon 没有账号、分析、遥测、广告或推送服务，也不连接任何 Cuven Solomon 运营的服务器。"
        ),
        Statement(
            title: "连接详情的数据只在本机",
            summary: "速度、流量等统计只在本机计算，断开后清零。",
            text: "速率、流量、延迟和隧道扩展的内存用量由隧道扩展在内存中计算，只在你打开「连接详情」「诊断」或「扩展资源」时传给应用，断开连接后清零，不离开设备。只有 iOS 拒绝应用与隧道扩展直接通信时（签名问题，见「诊断」），统计才经本机钥匙串中的一个加密临时项转交（统计中转）：只在「连接详情」打开时写入，读取后、离开「连接详情」时和隧道停止时删除，只有本应用 VPN 配置中的随机密钥能解开。其中只含直接通信时同样的统计（计数、时长、往返时间、连接阶段、协议和密钥交换算法、保护状态（含 DNS 的实际去向）、隧道扩展的内存、CPU 时间和垃圾回收次数、唤醒与唤醒后重连的次数、服务器 IP 是否可能被封锁的标记、追踪器拦截的计数（含被拦截服务在追踪器列表中的编号，不含域名）、隧道核心最近一次捕获的内部错误报告（出错位置和调用栈，不含地址），以及每次启动隧道时随机生成的会话编号），另加扩展版本号、扩展收到请求的方式和用于校验的随机编号、序号与时间，没有网站、地址或密钥。为了更快重连，隧道扩展在内存中保留与服务器的会话恢复数据（TLS 会话和 QUIC 地址令牌）和各网络上哪种通道可用的记录（网络只以接口和不含地址的摘要区分）；其中 Cuven Solomon 的 TLS 会话票据另在钥匙串中保存一份（只存于本机、不同步，只对应当前服务器和密钥），供扩展重启后的首次连接恢复会话，高安全模式不保存，「删除服务器」时删除；其余在扩展进程结束时清除，不写入存储。标准模式下默认开启「快速恢复连接」（QUIC 0-RTT）：服务器开启 -early-data 时，重连的连接请求在握手完成前发出，这部分没有前向保密，但不含网页或应用数据，被重放的请求不会转发任何数据；高安全模式和智能模式下从不使用 0-RTT。"
        ),
        Statement(
            title: "追踪器拦截",
            summary: "拦截在本机进行，计数断开后清零。",
            text: "拦截在隧道扩展内进行。隐私报告的计数（按类别和服务计，服务只记追踪器列表中的编号，不含域名）和其他统计一起传给应用，需要统计中转时也经它转交。扩展另在内存中保留最近 10 分钟、最多 32 条拦截记录（只有追踪服务的编号、类别、拦截方式和多久之前），只经直接通信随追踪器设置的回复传给应用，从不经统计中转；应用目前不显示也不保存它。计数和记录都只在扩展内存中，断开后清零，不保存。"
        ),
        Statement(
            title: "应用自己会联系谁",
            summary: "只联系你的服务器、你选的 DNS，以及你手动检查更新时的 GitHub。",
            text: "你扫描的服务器（隧道和设备登记）；所选的 DNS 服务（经隧道）；模块来源 GitHub（仅在你轻点「检查更新」或「下载并评测」时）。它们能看到连接的 IP 地址和时间。未连接 VPN 时，以及建立隧道前解析服务器的域名时，域名查询交给当前网络的 DNS。开启例外网络时，例外域名在隧道外解析：先交给当前网络的 DNS，失败时以明文直接询问所选 DNS 服务；例外网站由隧道扩展直接连接。除此之外，应用不联系任何服务器。"
        ),
        Statement(
            title: "模块更新",
            summary: "只在你手动检查时下载，只下载签名的数据。",
            text: "只在你在「设置 › 诊断 › 模型」轻点「检查更新」或「下载并评测」时联网：从 GitHub（raw.githubusercontent.com，以后改为项目所有者的 Cloudflare R2）下载签名的索引和数据包，没有后台或自动检查。请求使用临时会话和通用 User-Agent，连接 VPN 时经隧道，不带设备或用户信息。下载的只有签名的数据（模型权重、名单和参数），从不下载代码；签名、校验和、序号或边界不符的都会被拒绝。"
        ),
        Statement(
            title: "模块保存在哪里",
            summary: "保存在本机，加密且不进备份，可随时恢复内置版本。",
            text: "应用在 Application Support/Modules 保存最近接受的索引、下载的数据包、启用状态和更新记录（只有模块、版本和时间）；这些文件使用完全数据保护（锁屏后不可读），不进入设备备份。隧道扩展通过钥匙串中的一项取得已启用的模块，每次连接前重新校验；扩展记住它用过的最新索引序号，比它旧的模块数据整体改用内置版本；这一项被改动，扩展也只会使用曾由所有者签名、通过边界和必需用例且不旧于这个序号的版本，或回落到内置版本，从不运行未签名的数据。「恢复内置版本」或更新记录中的「撤销」可随时回退；内置版本始终编译在应用中。"
        ),
        Statement(
            title: "状态通知在本机生成",
            summary: "不经过推送服务，不含服务器地址或名称。",
            text: "开启「通知」后，提醒由本机的隧道扩展生成，不经过推送服务或任何服务器。通知只含固定的通用文字，不含服务器地址、名称或密钥。"
        ),
        Statement(
            title: "本机保存的内容",
            summary: "只保存设置和密钥。可在「设置 › 诊断 › 本机保存的内容」核对。",
            text: "系统 VPN 配置（服务器地址、端口、证书校验方式、开关，以及统计中转的随机密钥和它的生成时间）、钥匙串中的连接密钥，以及外观、通知等界面偏好。隧道最近一次启动或停止的结果（事件、代码和时间，精确到分钟，不含地址或流量）保存在钥匙串中，供「诊断」显示，删除服务器时删除。钥匙串中另有「服务器提示」：服务器上次连接后是否允许更快的首次连接，以及给出这项许可的服务器的 WireGuard 公钥（不是密钥）；服务器不再允许时清除，删除服务器时删除。为兼容重签名，钥匙串中另存一份 VPN 配置（服务器地址、端口、证书指纹和开关、通知与追踪器放行设置、例外规则、统计中转密钥，以及凭据的引用），删除服务器时删除；若签名使用带通配符的钥匙串组，用同一证书签名的其他应用能读到这份副本，包括例外规则中的域名（和连接凭据一样），改动过的副本会被拒绝；此模式下例外规则和通知设置的改动在重新连接后生效。例外网络的规则保存在应用的偏好设置、系统 VPN 配置（重签名时另在上述钥匙串副本中）和隧道扩展的缓存中，不随二维码分享。开启追踪器拦截后，你放行的追踪服务（追踪器列表中的编号和名称）保存在应用的偏好设置和系统 VPN 配置中，删除配置时删除。智能模式另保存两种协议各自的连接成功和失败计数，不含地址、时间或访问的网站。开启通知后，隧道扩展另记录几类提醒最近一次的发送时间（超过 24 小时的在下次记录时删除）和最多 4 次提醒的时间（超过 1 小时即不再计入，下次记录时删除），只用来限制提醒频率。隧道扩展另在它自己的偏好设置里保存它用过的最新模块索引序号（只是一个数字，用来拒绝旧的模块数据，保留到卸载应用）。删除配置不会清除隧道扩展自己的偏好设置：例外规则缓存和通知偏好在下次保存配置并连接时被新配置取代；提醒限频记录只在下次发出提醒时更新，智能模式的连接计数只在智能模式配对连接时更新，模块索引序号保留到卸载应用。卸载应用不会删除钥匙串中的密钥，请先用「删除服务器」；设备备份包含偏好设置文件（含例外规则和追踪器放行）。可在「设置 › 诊断 › 本机保存的内容」核对实际保存了什么。"
        ),
        Statement(
            title: "密钥",
            summary: "保存在钥匙串，界面从不显示。",
            text: "单设备二维码的私钥、预共享密钥和封装密钥来自二维码；多设备二维码的私钥由本机生成，预共享密钥和封装密钥在登记时由服务器加密下发。它们保存在钥匙串，界面从不显示。「删除服务器」会删除本应用保存的全部密钥，包括本机生成的设备密钥。"
        ),
        Statement(
            title: "本机加固",
            summary: "离开应用或录屏时，敏感内容会被遮盖。",
            text: "应用不在前台、或被控制中心和通知中心盖住时，整个窗口（包括弹窗和面板）被遮盖，应用切换器里只看得到遮盖画面。录屏、镜像或隔空播放时，扫码画面、服务器地址、端口、证书指纹、隧道地址和域名被隐藏；需要时可点「仍然显示」，只对这次录制有效。服务器地址、证书指纹和隧道地址只能长按后「拷贝」，「复制诊断信息」和扩展资源的「拷贝」也一样：只留在本机剪贴板，不经通用剪贴板同步，10 分钟后清除。应用不接受第三方键盘。应用和隧道扩展各带一份隐私清单（不追踪、不收集数据），重签安装时系统不检查它，它只是一份可核对的声明。iOS 没有阻止静态截屏的公开接口。"
        ),
        Statement(
            title: "相机与照片",
            summary: "图像只在本机识别，不保存也不上传。",
            text: "扫描的图像只在本机识别，不保存也不上传。照片经系统照片选择器读取，不需要相册权限。"
        ),
        Statement(
            title: "服务器能看到什么",
            summary: "服务器能看到你的流量去了哪里，看不到加密内容。",
            text: "你的流量经过你扫描的服务器，由部署它的人运营。任何模式下，服务器所在的主机都能看到流量的去向，所选 DNS 服务（默认 Cloudflare）能看到 DNS 查询；一键部署的中继日志不记录密钥和客户端地址。\n\n标准模式：服务器替你建立 TCP 连接，并代发 UDP（包括 QUIC），能在内存中看到它们的目标地址、端口和数据；HTTPS、QUIC 等加密内容仍然端到端加密。目标不记录、不保存，只保留总数计数。\n\n智能和高安全模式：服务器不替你建立连接，只转发加密数据；和所有 VPN 一样，它仍能看到流量去向，但看不到加密内容。"
        ),
        Statement(
            title: "服务器尽量少留痕迹",
            summary: "运营者可让服务器更快清除连接痕迹。",
            text: "一键部署的中继不记录你访问的目标，日志不含密钥和客户端地址。运营者可开启「痕迹清除」：会话结束约五分钟后，清除内核为每个 WireGuard 对端保留的最近握手时间和收发字节计数（不开启时保留到服务器重启）。运营者还可单独开启一个影响整台服务器的选项，让空闲的 TCP 连接跟踪记录约两小时后过期（系统默认约五天）；因为它影响服务器上的所有程序，默认关闭。\n\n两项都由运营者决定，应用无法确认服务器是否开启。"
        ),
        Statement(
            title: "快速重连与密钥更换",
            summary: "更快的重连和更新的密钥，各有一点取舍。",
            text: "快速重连（标准和智能模式）：重连时连接请求在握手完成前发出，这部分没有前向保密，但不含网页或应用数据。恢复凭据只存在本机钥匙串，不同步；高安全模式不保存；删除服务器时一并删除。\n\n后量子前向安全：服务器支持时，连接后不久并每两小时用 ML-KEM-768 更换 WireGuard 预共享密钥。更换生效前约一个往返的流量，由静态密钥和通道的后量子 TLS 保护。标准和智能模式下更换失败会继续用静态密钥，「连接详情」显示是否已更换；高安全模式下更换在连接前完成，失败则不连接。"
        ),
        Statement(
            title: "网络仍能观察到的信息",
            summary: "网络能看到你连接的服务器、时间和流量多少。",
            text: "接入网络能看到服务器的 IP 地址和端口、连接时间、流量时序、包数和总量；填充只隐藏单个报文的确切长度。服务器使用域名证书时，域名以明文出现在 TLS 握手中。闲置时保活间隔会拉长（高安全模式除外）；通道卡住时，会预先建立一条到同一服务器的 TCP 连接。"
        ),
    ]

    var body: some View {
        PanelPage("隐私说明", description: "我们不运营服务器，也不收集任何数据。轻点一项看详情。") {
            PanelCard {
                ForEach(Self.statements) { statement in
                    row(statement)
                }
            }
        }
    }

    private func row(_ statement: Statement) -> some View {
        let open = expanded.contains(statement.id)
        return Button {
            withAnimation(PanelMotion.adaptive(PanelMotion.expand, reduceMotion)) {
                if open { expanded.remove(statement.id) } else { expanded.insert(statement.id) }
            }
        } label: {
            HStack(alignment: .top, spacing: Space.s) {
                VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing + 2) {
                    Text(statement.title)
                        .font(.body.weight(.medium))
                        .foregroundStyle(CuvenColor.panelText)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    Text(open ? statement.text : statement.summary)
                        .font(.subheadline)
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .lineSpacing(Space.hair)
                        .fixedSize(horizontal: false, vertical: true)
                        .multilineTextAlignment(.leading)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                PanelDisclosureChevron(expanded: open)
            }
            .padding(.vertical, PanelMetrics.rowPaddingDouble + 2)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(PanelRowButtonStyle())
        .accessibilityValue(open ? "已展开" : "已收起")
        .panelRow()
    }
}
