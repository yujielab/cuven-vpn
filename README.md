# Cuven Solomon

Cuven Solomon 是面向 iOS 17 及以上的双协议 VPN 客户端，使用原生 SwiftUI 和 Network Extension，在 Packet Tunnel 扩展中批量收发 IP 包。连接信息只能通过扫描二维码导入。没有账号、分析、遥测或广告，监控数据只在本机内存中计算。

Cuven Solomon 也是本项目自研协议的名称：WireGuard 报文经 Cuven Solomon v3 封装，由 HTTPS 载体传输：首选 HTTP/3（QUIC），UDP 受阻时改用 TCP 上的 HTTP/2 备用通道。服务器和代码中的 `cuven-wg-relay`、`cuven-relay.service`、`wg-cuven`、`/etc/cuven`、二维码前缀 `CUVEN1:` 和类型值 `"t":"wg"` 是 Cuven Solomon 组件沿用的内部名称，没有改变，已发出的二维码和已安装的服务器继续可用。

| 协议 | 客户端管线 | 服务端 |
| --- | --- | --- |
| Hysteria 2 | Cuven Solomon 实现 HTTP/3 认证、TCP 流和 UDP 会话封装，使用 quic-go 和 gVisor TCP/IP 栈 | 标准 Hysteria 2 服务端，证书由受信任的 CA 签发，或由链接中的证书指纹固定 |
| Cuven Solomon | Cuven Solomon v3 封装经 HTTPS 载体（HTTP/3；UDP 受阻时自动改用 TCP 443 上的 HTTP/2 备用通道）承载 WireGuard 报文（早期版本保存的配置也可用原始 UDP），使用内存 TUN 直接转发 IP | Cuven Solomon 中继和同机 WireGuard 服务端，可用[一键部署](#一键部署服务器)安装 |

两种协议各保存一份配置：「扫描二维码」设置主服务器，「服务器」页的「添加备用服务器」设置另一种协议的备用服务器。在「设置 › 协议」中选择「自动（推荐）」即启用自动回退：普通模式下首选协议在启动阶段连接失败时会尝试另一份配置，智能模式的回退见下文；选择某一种协议则固定使用它。HY2 的严格后量子模式要求服务端支持 TLS 1.3 的 X25519MLKEM768，并保持使用 HY2。「始终开启」让 iOS 在所有网络上自动连接，重连期间阻断流量，新扫描的配置默认开启，见[始终开启](#始终开启)。关闭它时，Wi-Fi、蜂窝网络和所有网络可分别作为 iOS 按需连接条件；手动断开会暂停自动连接，保存设置或手动连接可恢复。

DNS 随隧道生效，可选 Cloudflare（默认）、Quad9 或 Google。普通模式下查询经隧道以明文发往所选服务：Cloudflare 1.1.1.1 和 2606:4700:4700::1111，Quad9 9.9.9.9 和 2620:fe::fe，Google 8.8.8.8 和 2001:4860:4860::8888；高安全模式和智能模式使用该服务的 HTTPS DNS。早期版本保存的自定义 DNS 显示为「已保存的自定义 DNS」并继续生效。阻止局域网访问使用 iOS 路由与客户端过滤，仅在隧道期间生效。防绕过使用 iOS 的 `includeAllNetworks`，新配置默认开启，开启始终开启时强制开启，系统定义的流量例外仍适用。无论局域网开关如何，发往环回、未指定地址、链路本地（169.254.0.0/16、fe80::/10，包括 169.254.169.254 这类元数据地址）、组播、广播和 0.0.0.0/8 的报文都在隧道内丢弃，这些 IPv4 地址的 IPv4 映射形式、NAT64 知名前缀 64:ff9b::/96 形式，以及本地用途前缀 64:ff9b:1::/48 中以末 32 位嵌入的形式同样丢弃。隧道接口的占位地址每次启动时随机取自 198.18.0.0/15 和 fd00::/8：HY2 的接口地址都是占位地址；Cuven Solomon 使用配置的隧道地址，只有未配置地址的 IP 家族使用占位地址。未开启始终开启时，导入二维码和修改设置需要先断开连接；开启时连接期间也可以修改，保存后隧道重新启动。 [Apple VPN 路由文档](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)

私钥、预共享密钥、封装密钥和 HY2 凭据只来自二维码，保存在共享钥匙串，界面不显示。已保存的凭据只用于扫描时的服务器，不会发往其他服务器。「删除配置和密钥」移除系统 VPN 配置并删除钥匙串中两种协议的全部凭据，也删除多设备二维码的设备身份密钥；系统 VPN 配置已不存在时，应用启动会清理残留的密钥，多设备二维码的设备身份密钥除外（见「多设备二维码」）。应用不在前台时整个窗口被只显示标志的遮盖层盖住，包括扫描界面，遮盖层没有动画，应用切换器的截图不会露出设置。

## 界面

### 导航

应用有四个页面，用系统标签栏切换：

- 「连接」：状态图形和状态文字、连接按钮、当前服务器和保护状态。没有配置时显示扫描说明；保存过始终开启、等待 iOS 自动连接时显示「等待自动连接」；始终开启被暂停时显示「恢复」。
- 「监控」：连接期间的实时速率、流量、连接信息、加密路径、流量构成和保护清单，见下文。
- 「服务器」：主服务器和备用服务器的只读卡片（名称、地址、协议、证书校验方式，均来自二维码）、「重新扫描」、「添加备用服务器」和「删除配置和密钥」。
- 「设置」：VPN 连接（协议、始终开启、自动连接）、安全（智能模式、高安全模式、后量子加密、阻止局域网访问、防止应用绕过 VPN）、隐私与流量（DNS、[流量混淆](#流量混淆)、报文大小整形）、通用（通知、外观）和关于（隐私与无日志、开源许可、版本）。

设置先修改草稿：底部的保存栏显示「有未保存的更改」和「保存设置」（连接期间为「保存并重新连接」），也可以「放弃」，放弃前会确认。「设置 › 协议」取代了早期版本的「自动回退协议」开关，只列出已扫描的二维码允许的选项。不能修改时，开关保持可见并在页面顶部或行下说明原因；被其他设置强制的开关显示为开启且不可更改，例如开启智能模式后的高安全模式。

状态用一组线条图形表示，每次状态变化时旧图形淡出，新图形逐笔画出：未连接是虚线圆环，正在连接是圆弧加箭头，重新连接和应用设置是圆环加扇形，已连接是圆环加对勾，始终开启已暂停是虚线圆环加横线，连接失败是虚线圆环加叉，断网保护拦截中是圆环加斜线。图形只是装饰，VoiceOver 朗读的是旁边的状态文字。

浮动控件（标签栏、浮动导航栏、工具栏按钮、连接按钮、保存栏、扫描界面的按钮）在 iOS 26 及以上使用 Liquid Glass，iOS 17–25 使用材质背景；卡片、图表和设置行始终不透明。滚动内容在顶部和底部栏下渐进模糊。动效短而克制，没有旋转的加载图标，数字变化时逐位滚动。开启「减弱动态效果」时只保留淡入淡出，「降低透明度」时浮动控件改用不透明背景，「增强对比度」时改用高对比度配色。

### 监控

「监控」只在隧道已连接或正在重新连接时显示实时数据，正在连接时显示连接进度，未连接时显示连接按钮和已保存配置的保护状态：

- 实时：上传和下载速率（每秒更新）、本次连接的上传和下载总量（隧道内的数据，不含协议开销），以及最近 60 秒的吞吐量曲线。
- 连接：运行时间、协议、通道、延迟（QUIC 测得的平滑 RTT 和最低值）、TLS 协商的密钥交换（例如 X25519MLKEM768）、重连次数，以及自动回退发生过的协议切换。
- 加密路径：本机经通道到服务器再到互联网，标出是否使用后量子密钥交换。
- 流量构成：仅 Cuven Solomon 经 HTTPS/3 时显示，线上总字节中真实流量与「协议开销与填充」（WireGuard、Cuven Solomon 封装、填充和 QUIC 的开销）的比例。
- 保护：断网保护、防绕过、加密 DNS、后量子密钥交换和 IPv6 的实际状态。

数据由隧道扩展在内存中计算，只在「连接」或「监控」页显示且应用在前台时读取（「监控」每秒一次，「连接」每 30 秒一次），断开连接后清零，不写入磁盘，也不发往任何地方，其中不含地址和密钥。

连续几次读不到数据时，「实时」下显示「暂时读不到隧道统计数据」和一行原因，页首显示「读不到统计」：

- 隧道扩展没有回复：系统没有把请求交给隧道扩展，或没有转回回复。隧道能上网而一直如此时，可能是重签时主应用和扩展的授权不一致，例如两个包用了同一个描述文件；按「标识符与重签」为扩展单独签名后重新安装。
- 隧道扩展回复超时：扩展 2 秒内没有回复。稍后到达的回复仍会显示。
- 隧道扩展版本过旧：正在运行的扩展早于「监控」。重新安装应用，断开后重新连接。
- 隧道尚未建立会话：扩展正在启动或已停止。
- 统计数据格式不兼容：应用和扩展不是同一版本。
- 无法与隧道扩展通信：系统拒绝发送请求，括号中是系统错误的域和代码。

### 外观

「设置 › 通用 › 外观」可选系统、浅色或深色，默认跟随系统，立即生效，不需要保存。它只保存在本机，不属于 VPN 配置。

### 隐私与无日志

「设置 › 关于 › 隐私与无日志」说明 Cuven Solomon 不收集什么、本机保存什么、别人仍能看到什么：

- 没有账号、分析、遥测、广告或推送服务，也不连接任何 Cuven Solomon 运营的服务器。
- 本机只保存系统 VPN 配置（服务器地址、端口、证书校验方式和开关）、钥匙串中的连接密钥、外观和通知等界面偏好、智能模式的各协议连接成功和失败计数（不含地址、时间或访问的网站），以及开启通知后用于限制提醒频率的发送时间：几类提醒各自最近一次的时间（24 小时后删除）和最近至多 4 次有声音或横幅的提醒的时间（只计 1 小时内的）。
- 监控数据只在内存中。一键部署的中继日志不记录密钥和客户端地址，但服务器能看到流量的去向，所选 DNS 服务能看到 DNS 查询。网络仍能观察到的信息见「仍可被观察的信息」。

### 开源许可

「设置 › 关于 › 开源许可」列出编入隧道扩展的开源组件：Go 标准库和运行时、golang.org/x 的 crypto、exp、mobile、net、sys、text、time，以及 quic-go、qpack、btree、uTLS（及其依赖 brotli 和 klauspost/compress）、wireguard-go 和 gVisor，显示版本、SPDX 许可证标识和许可证全文。一个组件含多种许可证时标为 `NOASSERTION`，界面显示「见许可证全文」。仅用于构建的工具（例如 golang.org/x/tools）不在其中。

列表 `ios/App/Resources/OpenSourceLicenses.json` 由 `scripts/gen-licenses.sh` 生成。它运行 `core/cmd/cuven-licenses`（只用标准库）：用 `go list -deps` 找出 iOS 框架实际链接的包，从 `core/vendor` 中每个包目录到其模块根目录收集 LICENSE、COPYING、NOTICE 和 PATENTS 文件并按内容去重，Go 本身的许可证取自工具链，版本取 `go.mod` 的 `go` 指令。修改 `core/go.mod` 或 `core/vendor` 后需重新运行脚本；列表过期时 `go test ./cmd/cuven-licenses` 失败。

## 一键部署服务器

在 Debian 11–13 或 Ubuntu 20.04–24.04（amd64 或 arm64）上以 root 运行，RHEL 系（dnf）尽力支持：

```sh
curl -fsSL https://github.com/yujielab/cuven-vpn/releases/latest/download/cuven-install.sh | sudo bash -s -- [选项]
```

脚本只部署 Cuven Solomon 服务端（内核 WireGuard 加 HTTPS/3 模式的 Cuven Solomon 中继 `cuven-wg-relay`），不含 HY2 服务端。它从同一个 Release 下载中继和 `cuvenctl`，按 `SHA256SUMS` 校验 SHA-256 后安装，然后添加第一个多设备二维码（默认名称 `home`）并在终端显示，每台要使用这台服务器的设备都用 Cuven Solomon 的「扫描二维码」扫描它即可，各自登记自己的密钥（见「多设备二维码」）。`--single-device` 改为像以前一样添加一个单设备客户端。不是来自 Release 的副本（例如仓库中的脚本）只在同时给出 `--binary` 和 `--cuvenctl` 时运行。需要内核 WireGuard（Linux 5.6 及以上或移植了 WireGuard 的内核），OpenVZ 和 LXC 类 VPS 通常没有。多设备二维码约 65–77 列宽，单设备客户端的二维码约 81–93 列宽，终端更窄时会折行而无法扫描，`cuvenctl` 能检测到时会提示。

| 选项 | 作用 |
| --- | --- |
| `--domain 域名` | 向 Let's Encrypt 申请该域名的证书，二维码携带域名、不含指纹。域名须已解析到本机，TCP 和 UDP 443 须可从公网访问。验证使用 TCP 443 上的 TLS-ALPN-01，不需要 80 端口。使用即表示接受 CA 的服务条款 |
| 不带 `--domain` | 在 `/etc/cuven/tls` 生成自签名证书，二维码携带证书指纹、不含域名 |
| `--no-domain` | 把使用 `--domain` 的安装改回自签名证书 |
| `--host IP` | 写入二维码的公网 IPv4 或 IPv6 地址。默认取默认路由网卡的地址；该地址是私有或 CGNAT 地址等找不到公网地址的情况下，才查询 api.ipify.org 或 api64.ipify.org |
| `--port 端口` | 中继端口，默认 443，不能是 WireGuard 使用的 51820；使用 `--domain` 时必须是 443 |
| `--name 名称` | 第一个多设备二维码的名称，默认 `home`，1–24 个 `A-Z a-z 0-9 _ -` 字符；与 `--single-device` 同用时是第一个客户端的名称，默认 `iphone`，1–32 个 `A-Z a-z 0-9 . _ -` 字符 |
| `--devices N` | 第一个多设备二维码最多登记的设备数，1–253，默认 5 |
| `--expires 时长` | 新设备可以用第一个多设备二维码登记的时长：`1h`–`8760h`、`1d`–`365d` 或 `never`，默认 `7d` |
| `--single-device` | 添加单设备客户端（`cuvenctl add-client`），不添加多设备二维码 |
| `--version vX.Y.Z` | 安装指定 Release |
| `--binary 路径`、`--cuvenctl 路径` | 使用本地文件，不下载 |
| `--yes` | 不询问确认 |

再次运行即升级，保留 WireGuard 服务器密钥、证书（指纹不变）、全部客户端和多设备二维码，省略的选项沿用上次的值。升级不添加二维码或客户端，除非 `--name` 给出一个还没有使用的名称。更换端口或在域名与自签名证书之间切换会使已有二维码失效，脚本会先确认，没有终端时需要 `--yes`。

安装内容：

- 软件包 wireguard-tools、qrencode、iptables、ca-certificates、curl 和 iproute2，以及 `/usr/local/bin/cuven-wg-relay` 和 `/usr/local/sbin/cuvenctl`。
- WireGuard 接口 `wg-cuven`（`/etc/wireguard/wg-cuven.conf`，服务 `wg-quick@wg-cuven`）：UDP 51820（已被其他 WireGuard 接口或程序占用时，脚本在写入 Cuven Solomon 的文件和配置前报错退出），MTU 1280，地址 10.66.66.1/24，服务器有全局 IPv6 地址时另加 fd66:66::1/64。
- 服务 `cuven-relay.service`：以无登录的系统用户 `cuven-relay` 运行 `cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -tcp-decoy=true -key-file /etc/cuven/relay-keys -enroll-key-file /etc/cuven/enroll-keys -enroll-socket /run/cuven-enroll.sock -max-peers 512 -max-peers-per-ip 16 -max-sessions-per-key 4` 及证书参数，只有 `CAP_NET_BIND_SERVICE` 权限，并启用 systemd 沙箱。服务类型为 `Type=notify`（中继读完密钥、开始监听后才算启动），`Restart=always`，`systemctl reload` 发送 SIGHUP 让中继重新读取密钥文件。ACME 数据在 `/var/lib/cuven-relay/acme`。
- 设备登记助手 `cuven-enroll.socket` 和 `cuven-enroll@.service`：套接字 `/run/cuven-enroll.sock`（0660，`root:cuven-relay`），每个连接由 systemd 启动一个新的 `cuven-wg-relay -enroll-helper` 进程，以 root 运行，但只有 `CAP_NET_ADMIN`（执行 `wg syncconf`）和 `CAP_CHOWN`（把密钥文件交给中继的属组）两项权限，不能创建 IP 套接字（`RestrictAddressFamilies=AF_UNIX AF_NETLINK`、`IPAddressDeny=any`），文件系统只读，只有 `/etc/cuven` 和 `/etc/wireguard` 可写，20 秒后强制结束。它再用 `SO_PEERCRED` 确认对方是 root 或 `cuven-relay`，校验请求和设备的证明后才改动配置。面向互联网的中继因此仍不能修改 WireGuard、读取服务器私钥或授权登记：即使中继被攻破，攻击者也只能转发请求。
- `/etc/cuven`：`relay-keys`（`root:cuven-relay` 0640，每行 `<密钥> # <客户端名>`）、`enroll-keys`（`root:cuven-relay` 0640，每个多设备二维码一行 `<密钥> # <二维码名>`）、`codes`（root 0600，多设备二维码的状态、上限、已用数、期限和二维码密钥）、`clients`（0600，名称、WireGuard 公钥、地址、添加日期，以及设备所属的二维码和机型）、`revoked`（0600，已吊销设备的公钥）、`lock`（0600，`cuvenctl` 和登记助手共用的锁）、`tls/key.pem`（0600，属 `cuven-relay`）、`tls/cert.pem` 和设置文件 `cuven.conf`。只有 root 写密钥文件，中继经属组读取；旧版本中属 `cuven-relay` 的 `relay-keys` 在升级时改为 `root:cuven-relay` 0640。
- 多文件改动按事务进行：先把要改的文件备份到 `/etc/cuven/.txn`（WireGuard 配置备份到 `/etc/wireguard/.cuven-txn`，服务器私钥不离开该目录），写入清单后才改文件，完成后删除备份。改到一半断电或崩溃时，下一次 `cuvenctl` 命令、登记请求或开机时 `wg-quick@wg-cuven` 的 `ExecStartPre=-cuven-wg-relay -enroll-admin recover`（drop-in `/etc/systemd/system/wg-quick@wg-cuven.service.d/cuven-recover.conf`）会恢复原状；恢复失败也不会阻止 WireGuard 启动。
- `/etc/sysctl.d/99-cuven.conf`：开启 IPv4 转发，使用 IPv6 时开启 IPv6 转发，并为 QUIC 调大 UDP 缓冲区。脚本还开启 NTP，服务器和 iPhone 的时钟误差需在 90 秒以内。

对外只需开放 UDP 和 TCP 443（或 `--port`），TCP 承载伪装站点和 Let's Encrypt 验证。ufw 或 firewalld 启用时，脚本放行这两个端口，更换端口时关闭旧端口（firewalld 尽力而为）。WireGuard 的 UDP 51820 只接受本机中继经环回发来的报文，其他来源一律丢弃（IPv4 和 IPv6）。`wg-cuven` 启动时把转发和 NAT 规则写入 iptables 链 CUVEN-INPUT、CUVEN-FORWARD 和 CUVEN-POSTROUTING：客户端可以访问互联网，但不能互访，也不能访问 169.254.0.0/16（云元数据地址），外部只有回包能到达客户端。

用 `sudo cuvenctl` 管理多设备二维码、设备和客户端：

| 命令 | 作用 |
| --- | --- |
| `code add 名称 [--max N] [--expires 时长\|never]` | 添加多设备二维码并显示：最多 N 台设备（1–253，默认 5），新设备可在该时长内登记（`1h`–`8760h` 或 `1d`–`365d`，默认 `7d`）。`--show-text` 同时输出 `CUVEN1:` 文本，`--payload-only` 只输出文本 |
| `code show 名称` | 再次显示二维码（同样接受 `--show-text`、`--payload-only`） |
| `code open 名称 [--max N] [--expires 时长\|never]` | 重新开放二维码、延长期限或提高上限；上限不能低于已登记的设备数 |
| `code close 名称` | 停止接受新设备，已登记的设备照常使用；可再 `code open` |
| `code revoke 名称 [--devices] [--yes]` | 删除二维码（不可恢复），之后扫描它的设备收到「已吊销」。`--devices` 同时吊销它的全部设备 |
| `code list` | 只列出多设备二维码 |
| `device revoke 名称 [--reuse-slot] [--close-code]` | 吊销一台设备：删除其 WireGuard Peer 和封装密钥并断开它的连接，记录这把设备密钥不能再用该二维码登记。`--reuse-slot` 把名额还给二维码，`--close-code` 同时关闭二维码 |
| `add-client 名称` | 添加单设备客户端：分配 10.66.66.x（启用 IPv6 时另分配 fd66:66::x），生成新密钥，显示一次二维码。`--show-text` 同时输出 `CUVEN1:` 文本，`--payload-only` 只输出文本 |
| `list` | 多设备二维码（状态 `open`、`closed`、`expired` 或 `full`，已用名额，新设备截止时间，已吊销的设备数），以及客户端和设备的名称、所属二维码、机型、地址、添加日期和最近一次握手（`wg-cuven` 未运行时握手显示为 `unknown`）。已吊销二维码的设备在二维码名后标 `*` |
| `remove 名称` | 吊销单设备客户端：删除其 WireGuard Peer 和封装密钥；名称是设备时等同 `device revoke` |
| `status` | 服务和登记助手状态、地址和端口、证书（指纹或域名）、客户端、设备、二维码和密钥数量、`wg show` |
| `uninstall [--yes]` | 确认后先停止并移除登记助手，再移除服务、接口、全部密钥和配置、系统用户、防火墙规则和 ufw/firewalld 端口。wireguard-tools 和 qrencode 保留，IP 转发到重启前保持开启 |

添加或删除客户端不再重启中继，已连接的其他设备不受影响：`cuvenctl` 让中继重新读取密钥文件（`systemctl reload`），并等待中继在 `/var/lib/cuven-relay/reload-status` 中确认读到的正是这些文件（最多 3 秒），没有确认时命令失败并提示查看 `journalctl -u cuven-relay.service`。吊销设备时，只有确认之后才报告“连接已断开”。既没有密钥也没有多设备二维码时中继停止，下次添加时再启动。

最多 253 台设备（含单设备客户端），256 个中继密钥，64 个多设备二维码。

安全说明：

- 二维码含有该客户端的全部密钥（WireGuard 私钥、预共享密钥和封装密钥），等同密码。只在要使用的设备上扫描，不要拍照或转发。
- 二维码只显示一次。服务器不保存客户端私钥，只保存所需的公钥、预共享密钥和封装密钥。
- 二维码丢失或泄露时，用 `cuvenctl remove 名称` 吊销，再添加新客户端。
- 密钥不出现在命令行参数中。临时文件位于内存中的 `/run`，用后覆盖并删除。只有 `--show-text` 和 `--payload-only` 会输出二维码文本。
- 多设备二维码不含任何设备的密钥，但持有它的人可以在二维码开放、未满且未过期时登记新设备，同样只发给信任的人（见「多设备二维码」）。

## 多设备二维码

一个多设备二维码（`CUVEN1` 类型 `enroll`）可供多台设备使用：

- 工作方式：每台扫描它的设备用 CryptoKit 生成自己的 WireGuard 密钥，私钥只保存在本机钥匙串，然后经中继向服务器登记（先走 HTTP/3，不通时改用 TCP 备用通道），得到自己的名称（如 `home.1`）、隧道地址、预共享密钥和封装密钥，保存为一个普通的 Cuven Solomon 配置。二维码本身不能连接。登记结果用只有设备和服务器上的登记助手才能算出的密钥加密，中继只转发密文，读不到预共享密钥和封装密钥；登记请求还绑定到本次 TLS 会话，录下来重放也没有用。
- 上限和期限：每个二维码最多登记 `--max` 台设备（默认 5），新设备只能在期限内（默认 7 天）登记；到期、满额或 `code close` 后已登记的设备照常使用，`code open` 可重新开放。
- 每台扫描的设备占用一个名额，包括只是试一试的设备；`device revoke --reuse-slot` 可退回名额。同一台设备再次扫描同一个二维码不会占用新名额，得到的是原来的登记（二维码已关闭、过期或满额时也一样），没有变化时不会改动已保存的配置。
- 「删除配置和密钥」会删除设备身份密钥，之后再扫描会占用一个新名额。应用启动时清理残留密钥不会删除设备身份密钥：重装应用后钥匙串仍在，再次扫描可沿用原来的名额。
- 旧版应用扫描多设备二维码时提示「二维码中的服务器类型不受支持，请更新 Cuven Solomon。」。

吊销：

| 操作 | 效果 |
| --- | --- |
| `device revoke 名称` | 删除该设备的 WireGuard Peer、封装密钥和现有连接，记录这把设备密钥不能再用该二维码登记。名额仍算已用，`--reuse-slot` 退回 |
| `code close` / `code open` | 停止或恢复接受新设备，已登记的设备不受影响，可随时撤回 |
| `code revoke` | 删除二维码及其吊销记录，不可恢复；扫描它的设备收到「已吊销」（中继重启前），已登记的设备仍可使用 |
| `code revoke --devices` | 同时吊销该二维码的全部设备 |

需要说明的是：吊销一台设备只能阻止这把设备密钥，持有二维码的人仍可在二维码开放且未满时登记一台新设备。要彻底阻止，请同时关闭二维码（`code close`，或吊销时加 `--close-code`）。吊销记录按设备公钥的编码记录，真正的上限是名额，而不是吊销记录。

二维码泄露时，持有者可以在二维码满额、关闭或到期前登记设备，但读不到其他设备的密钥，也不能冒充已登记的设备；`cuvenctl list` 能看到这些设备，`device revoke` 可将其移除。默认上限（5 台、7 天）限制了影响范围。

应用在登记期间显示「正在登记设备…」，完成后显示「已登记为 home.1」并保存配置；失败时说明原因，例如二维码已满、已过期、已关闭、已吊销、本设备已被吊销、服务器繁忙或连不上服务器。登记通过单独链接的一个小型 Go 框架（`CuvenEnroll.xcframework`，只在主应用中）完成，因为请求需要绑定 TLS 导出密钥，并与隧道使用同样的 HTTP/3 和 TCP 备用通道握手。

其余已知风险：

- 被修改的应用持有二维码时，设备被吊销后仍可生成新密钥再次登记，只受名额和期限限制。
- 中继进程内存中有全部中继密钥和二维码的中继密钥。拿到它们的人可以建立中继会话（WireGuard 仍需要设备密钥）并访问登记路径，但不能登记设备（没有登记密钥）、读取预共享密钥（已加密）或改动 WireGuard。
- 发往未知路径的问候请求（二维码已删除、服务器重装）会把与本次 TLS 会话绑定的认证头转给代理的伪装源站，它在那里没有用处；请求体从不发送。
- `wg syncconf` 以配置文件为准：不经配置文件、手动加到 `wg-cuven` 的 Peer 会在下一次登记时被移除。
- 应用多带一个 Go 运行时（小型框架，启动时初始化）。
- systemd 的 `Type=notify`、`ProtectSystem=strict` 下的套接字权限、`CollectMode` 和 `ProcSubset` 在 CI 的 Ubuntu 24.04 上验证；Debian 11、12 和 Ubuntu 22.04 应手动试装一次。

## 导入配置

应用没有文本输入框，服务器、密钥和证书校验信息只能来自二维码：

- 「连接」和「服务器」页工具栏中的「扫描二维码」始终显示，断开连接后可用；已保存的配置开启了始终开启时，连接期间也可用。扫描界面使用后置广角相机，没有时用其他相机；也可以「从照片识别」照片或截图中的二维码，照片经系统照片选择器读取，不需要相册权限。图像只在本机识别，不保存也不上传。
- 支持 `CUVEN1:` 二维码（Cuven Solomon，总是使用 HTTPS/3 载体，格式见下）和 `hysteria2://`、`hy2://` 链接（见「配置 Hysteria 2」）。其他内容提示“这不是 Cuven Solomon 配置二维码”。错误提示不包含二维码内容。画面或照片中有多个二维码时需只保留一个。
- 「服务器」页只读，显示名称、协议、地址和证书校验方式，标有「由二维码决定」。更换服务器或密钥时「重新扫描」。主服务器的扫描结果在点「保存并连接」或「保存设置」后才写入钥匙串，之前卡片标为「待保存」。
- 「添加备用服务器」（或「设置 › 协议」中的「添加另一种协议」）添加另一种协议的备用服务器：需先保存主服务器，扫描后立即保存，在「设置 › 协议」中选择「自动（推荐）」后生效，并在该服务器允许的范围内沿用主服务器的开关。
- 开关只能比二维码更严格：二维码规定的服务器、证书校验（域名或指纹）和 Cuven Solomon 的 HTTPS/3 载体不能关闭。首次扫描的配置默认开启始终开启，首次扫描 Cuven Solomon 二维码时还默认开启智能模式。
- 没有相机权限时可到“设置”中允许，或改用照片识别。分屏或多个应用同时显示时 iOS 可能暂停相机，也可改用照片识别。扫描界面关闭或应用离开前台时相机停止。

`CUVEN1` 格式：`CUVEN1:` 后接紧凑 UTF-8 JSON 的 base64url 编码（不带 `=` 填充），全文不超过 2048 字节。解码器拒绝重复键、未知键、类型错误和任何校验失败的字段。

| 键 | 必填 | 内容 |
| --- | --- | --- |
| `v` | 是 | 版本，等于 1 |
| `t` | 是 | 类型，等于 `wg`（经 HTTPS/3 的 Cuven Solomon） |
| `n` | 否 | 显示名称，1–32 个 `A-Z a-z 0-9 . _ -` 字符 |
| `h` | 是 | 中继的数值 IPv4 或 IPv6 地址，不带方括号 |
| `p` | 是 | 中继 UDP 端口 |
| `sni` | 否 | 证书域名（小写），CA 签发的证书使用 |
| `pin` | 否 | 证书指纹，64 位小写十六进制。`sni` 和 `pin` 至少有一个 |
| `k` | 是 | 客户端 WireGuard 私钥，标准 Base64（44 字符）的 32 字节，不能全为零 |
| `pk` | 是 | 服务器 WireGuard 公钥，规则同上 |
| `psk` | 否 | WireGuard 预共享密钥，规则同上 |
| `rk` | 是 | 封装密钥，规则同上 |
| `a` | 是 | 1–2 个隧道地址 `ip/前缀`，每种 IP 家族最多一个 |

多设备二维码（`t` 为 `enroll`）只含以下键，不允许 `psk`、`rk`、`a` 或其他键；旧版应用会因类型不受支持而拒绝：

| 键 | 必填 | 内容 |
| --- | --- | --- |
| `v` | 是 | 版本，等于 1 |
| `t` | 是 | 类型，等于 `enroll` |
| `n` | 否 | 二维码名称，规则同上 |
| `h` | 是 | 中继的数值 IPv4 或 IPv6 地址 |
| `p` | 是 | 中继端口（UDP 和 TCP） |
| `sni` | 否 | 证书域名 |
| `pin` | 否 | 证书指纹。`sni` 和 `pin` 至少有一个 |
| `k` | 是 | 二维码密钥：32 字节随机数，标准 Base64（44 字符），与私钥同样保密 |
| `pk` | 是 | 服务器 WireGuard 公钥 |

Go 实现位于 `core/cuvenpayload`，测试向量位于 `core/cuvenpayload/testdata`（多设备二维码另见 `core/cuvenenroll/testdata/vectors.json`），iOS 测试使用同一组向量。`cuven-wg-relay -client-payload` 生成二维码文本（见「中继命令行」）。

## 断线后保持阻断

隧道建立并安装路由后，Cuven Solomon 在任何模式下都不会因连接失败自行结束隧道：保留路由，丢弃流量，并按 1、2、4、8、16、30 秒的间隔重连，直到恢复、用户断开或 iOS 结束扩展。网络切换和设备唤醒先由连接核心就地处理（见[快速切换](#快速切换)），核心处理不了时扩展才整体重连：新网络不支持服务器地址的 IP 家族、核心 20 秒内恢复不了连接，或唤醒时 HY2 连接已超过 30 秒没有收到服务器的数据。整体重连时，从未连通的服务器地址立即重新解析；已连通的地址仍先尝试，在新网络上全部失败后再重新解析。未开启始终开启时，尚未安装路由的启动阶段失败会报告给系统。

### 快速切换

网络变化在扩展内部处理，多数情况下不拆除隧道，也不需要新的 WireGuard 握手：

- Wi-Fi 与蜂窝网络切换时，Cuven Solomon 把 QUIC 连接迁移到新网络的套接字上，约一个往返即可继续，WireGuard 会话和隧道内的 TCP 连接都保留。iOS 报告暂时没有可用网络时，核心暂停计时，网络恢复后继续。只有计费属性变化（例如进入低数据模式）时连接不动。
- 有流量却收不到服务器任何回应约 1–3 秒后（按测得的往返时间计算，限定在 1–5 秒），核心判定连接失效，先发一次探测确认，没有回应才迁移或换用新载体，以免误判引起重连。只发保活的空闲连接不会被误判。
- 换用新载体时先连接并认证新载体，再切换过去，2 秒后关闭旧载体（核内重连）。WireGuard 会话不变，隧道内的 TCP 连接保留；切换后立即发一次 WireGuard 保活，没有有效密钥时改为握手。
- HY2 换用新套接字时，代理的 TCP 连接和 UDP 会话都保留；QUIC 连接本身失效、需要重新连接时，代理的 TCP 连接会被重置，UDP 会话重新建立。为便于迁移，HY2 固定使用不超过 1280 字节的 QUIC 报文，不做路径 MTU 探测，吞吐量略低于此前。
- 有可用网络时 20 秒内在核内恢复不了，隧道才结束并由扩展整体重连（见上文）。
- 设备唤醒时，Cuven Solomon 由核心发一次探测，没有回应就按上面的方式恢复；HY2 仍按距上次收到服务器数据的时间判断。

限制：迁移换了地址，但服务器知道是同一连接；能同时看到两个网络的一方可按时间把它们关联起来。新套接字绑定 iOS 报告的网络接口（`IP_BOUND_IF`），这在 Packet Tunnel 扩展中的实际表现尚未在 iPhone 上验证。新网络不支持服务器地址的 IP 家族时仍需整体重连，由扩展轮换地址。

### 始终开启

「始终开启」位于「设置 › VPN 连接」。新扫描的配置默认开启，早期版本保存的配置读取时保持关闭。开启后：

- iOS 按需连接规则只有一条：在任何网络上连接，「自动连接」显示为「所有网络」且不可更改。设备重启并解锁后、iOS 结束扩展后或其他操作后，iOS 自动重新连接。
- 「防止应用绕过 VPN」强制开启并显示为不可更改，系统 VPN 配置总是带 `includeAllNetworks`。智能模式和高安全模式让系统服务也经隧道的设置不变。
- 启动阶段因网络或服务器原因（无法解析或连接服务器）失败时，扩展不向系统报告失败（否则 iOS 会推迟按需重启），而是安装该配置本应使用的路由、地址和 DNS（HY2 使用随机占位地址），完成启动并显示“正在重新连接”，丢弃流量，按上面的间隔重连，连接成功后照常使用。重连时服务器域名的每个地址都失败后重新解析，以免一直使用强制门户等返回的错误地址；普通模式启用自动回退时，两份配置轮流重试，直到其中一份连接成功。配置无效、读不到钥匙串中的密钥、系统路由与安全设置不一致等重试无法解决的错误仍使启动失败。
- 连接期间可以修改设置，也可以扫描主服务器和备用服务器的二维码。保存后 Cuven Solomon 停止隧道，等它断开（最多约 10 秒）再启动，「连接」页显示「正在应用设置」。其间保存的系统配置始终带 `includeAllNetworks` 和按需连接，始终开启本身在连接期间不能关闭。
- 点「断开连接」先弹出确认：断开会关闭始终开启，之后流量不经 VPN 直接发出，网站和所在网络会看到真实 IP。确认后 Cuven Solomon 保存关闭始终开启和按需连接的配置，再停止隧道；取消则什么都不做。
- 在 iOS“设置”中断开 VPN 时，iOS 会关闭按需连接。Cuven Solomon 回到前台后在「连接」页显示「始终开启已暂停」和「恢复」按钮，恢复会重新开启按需连接并连接。连接期间保存设置或扫描备用服务器也会恢复按需连接。
- 「删除配置和密钥」仍需先断开连接并确认，删除后系统 VPN 配置和按需连接一并移除。

始终开启保证的范围：

- 扩展运行期间的重连（包括启动阶段的失败和唤醒后的重连）中，路由保持安装，流量被丢弃，不会绕过 VPN 发出。
- 扩展崩溃或被 iOS 结束后，以及重新应用设置时停止和启动隧道的几秒内，保存的配置保留 `includeAllNetworks` 和按需连接，由 iOS 阻断流量并重新启动隧道。这两种情况的表现取决于 iOS 对 `includeAllNetworks` 的处理，尚未在真机上验证。

iOS 的限制：

- 手动断开（在 Cuven Solomon 中确认断开，或在 iOS“设置”中断开）后，流量不经 VPN 直接发出。
- DHCP、强制门户（captive portal）登录、VoLTE 等运营商服务和伴随设备（如 Apple Watch）的流量始终绕过隧道。APNs 推送和 Wi-Fi 通话、短信也绕过隧道，除非开启智能模式或高安全模式。
- 设备重启后首次解锁之前，扩展读不到钥匙串中的连接密钥，隧道无法启动。

## 状态通知

「设置 › 通用 › 通知」中可开启状态通知。默认关闭，开启时 Cuven Solomon 先说明用途，iOS 再请求通知权限，应用不会自行请求。通知由本机的隧道扩展发出，应用没有打开也有效，不使用推送服务，也不经过任何服务器。各类提醒可分别关闭：

- 正在重新连接：连接中断超过 8 秒（有网络时计时）时提醒，期间流量被拦截。
- 断网保护拦截：中断超过 40 秒时提醒，说明应用无法联网是因为 Cuven Solomon 在拦截流量，防止流量绕过 VPN 发出。
- 已恢复连接：发过中断提醒后，连接稳定 3 秒时静默更新为“已恢复”，5 分钟后自动清除。
- 意外断开：iOS 或其他 VPN 结束了 Cuven Solomon 的连接。
- 始终开启已暂停：在 iOS“设置”或控制中心断开了 VPN，iOS 暂停了按需连接，流量不再经过 VPN。
- 连接失败：自动连接因配置、密钥或（未开启始终开启时）服务器不可达而失败。由 Cuven Solomon 应用发起的连接，错误显示在应用中。

同一时间只有一条 Cuven Solomon 状态通知，状态变化时原地更新，连接恢复后自动清除。提醒之间至少间隔 30 秒，每小时最多 4 次有声音或横幅的提醒，超出后改为静默更新；扩展重启后，之前的提醒仍计入。通知只含固定的通用文字，不提及 VPN，也不写应用名称（iOS 会显示通知来自哪个应用），不含服务器地址、名称或密钥。建议在 iOS“设置 › 通知 › Cuven Solomon”把“显示预览”设为“解锁时”，锁屏只显示“状态有更新”；「通知」页显示当前的预览设置，“显示预览”为“始终”时，开启状态通知前的说明也会给出这条建议。在 Cuven Solomon 中断开连接、应用设置时的重启和 App 更新不会提醒。设备重启后首次解锁之前不会提醒。扩展崩溃或被 iOS 结束时无法发出通知。修改通知设置不需要保存，也不会重新连接：隧道运行时设置直接发给扩展，断开时写入系统 VPN 配置。

通知权限在 iOS 设置中关闭时，Cuven Solomon 不发通知，「通知」页显示“已在系统设置中关闭”和「打开系统设置」。签名包含时间敏感通知权限（`com.apple.developer.usernotifications.time-sensitive`，两个包都要有）并在 iOS 中允许时，流量不再经过 VPN 的提醒会以时间敏感级别发送，可在专注模式下提醒；默认构建不含此权限，以免重签时因描述文件缺少该能力而无法安装。

## 高安全模式

高安全模式启用 iOS 全流量策略、局域网阻止和隧道内 HTTPS DNS。默认使用 Cloudflare（cloudflare-dns.com），也可选 Quad9（dns.quad9.net）或 Google（dns.google），解析器地址随预设内置。解析器身份由 HTTPS 证书校验。Cuven Solomon 拦截应用直接发送的明文 DNS（53）、LLMNR（5355）和发往单播地址的 mDNS（5353）。Cuven Solomon 只放行对本机已发出流量的入站回包，以及引用这些流量的 ICMP 错误。入站报文不延长流的有效期：TCP 流在本机 5 分钟没有发出报文后失效，UDP 为 2 分钟，此后服务器主动推送的数据（例如长时间安静的 WebSocket、SSH 会话或 IMAP IDLE）会被丢弃，直到本机再次发送。普通模式不做这项过滤：经服务端能到达隧道地址的主机可以向设备发送未经请求的入站报文。

服务器地址需为 IP，以免在连接前解析服务器域名。`CUVEN1` 二维码总是携带 IP；服务器写成域名的 HY2 链接不能使用高安全模式和智能模式。证书域名和指纹来自二维码。高安全模式使用所选协议，跨协议回退暂停。

WebRTC 的 STUN/TURN 和普通应用 UDP 随 VPN 路由。站点获得的是实际出口映射。浏览器仍可能公开本机候选地址，VPN 无法更改第三方浏览器的候选列表。早期版本的「阻止应用 UDP」设置已移除，保存过该设置的用户会看到一次提示。DHCP、部分运营商及伴随设备流量仍适用 iOS 系统例外。应用与目标站之间的内容加密由 HTTPS 等应用协议负责。 [Apple 全流量路由文档](https://developer.apple.com/documentation/networkextension/nevpnprotocol/includeallnetworks)

## 智能模式

智能模式是 Cuven Solomon 最严格的配置，开关位于「设置 › 安全」顶部。它包含高安全模式的全部限制，另外强制：

- HY2 只接受 TLS 1.3 的 X25519MLKEM768 后量子混合密钥交换；
- Cuven Solomon 使用 HTTPS 载体（受阻时改用 TCP 备用通道），不用原始 UDP；
- 自动回退只在两份配置都是智能模式时可用。扩展按本机以往各协议的成功和失败次数选择起始协议（Beta-Bernoulli 汤普森采样，每记录一次结果，已有计数先乘 0.9 衰减，只保存计数，不保存地址），启动失败时尝试另一份配置，连续三次重连失败后保留路由并切换协议（网络切换和唤醒后的重连不计入）。所在网络可以通过阻断一种协议促使切换。

被强制的开关在开启智能模式后显示为开启且不可更改。首次扫描 Cuven Solomon 二维码时智能模式默认开启。加密仍由标准 TLS 1.3、QUIC 和 WireGuard 完成，智能模式不引入新的密码学，也不隐藏下文列出的可观察信息。

## 证书指纹

HY2 和 Cuven Solomon 的 HTTPS 载体（HTTP/3 和 TCP 备用通道）可由二维码携带证书指纹，即服务器叶证书 DER 编码的 SHA-256。每次连接（包括用会话票据恢复的连接）都校验指纹。`CUVEN1` 的 `pin` 为 64 位小写十六进制；HY2 链接的 `pinSHA256` 可用冒号或空格分隔，不区分大小写。

设置指纹后，服务器只按指纹认证：叶证书的 SHA-256 必须与指纹一致（常量时间比较），不再校验 CA 信任链和域名，TLS 1.3 握手签名仍按该证书校验。因为指纹随二维码送达，只有 IP 的服务器也能安全使用自签名证书。不匹配时 TLS 握手中止，HY2 认证信息和封装密钥都不会使用，错误信息不含指纹。没有指纹时使用 iOS 的常规 CA 信任和域名校验。可在服务器上计算指纹（证书链文件取第一张证书）：

```sh
cuven-wg-relay -print-pin -tls-cert cert.pem
openssl x509 -in cert.pem -outform der | sha256sum
```

HY2 链接可用 `pinSHA256` 参数携带指纹，例如 `hysteria2://凭据@203.0.113.10:443/?pinSHA256=AB:CD:…`。指纹绑定证书本身，更换证书（包括续期和 `-generate-cert -force`）后需重新扫描新的二维码，否则无法连接。一键部署的自签名证书有效期 10 年，重新运行安装脚本不会更换；Let's Encrypt 证书会定期续期，所以二维码携带域名而不固定指纹。

## 实验性报文大小整形

智能模式下的 Cuven Solomon 可在「设置 › 隐私与流量」开启「报文大小整形」（实验性），默认关闭。开启后，一个小型神经网络为客户端发往中继的每个 v3 报文选择填充后的大小，使大小分布接近模型的目标分布。它的限制：

- 内置模型 `core/shaping/model/default.json` 在训练工具内置的合成 QUIC 风格流量上训练，是演示模型，不模仿任何真实应用。应用只使用编译进去的这个模型，换模型需替换该文件后重新构建。
- 只改变报文大小，不改变时序、包数和总流量。填充只能变大，比封装更小的目标报文无法模仿。中继发往客户端的报文仍使用默认桶填充。
- 对真实流量识别系统的效果未经验证。在合成数据的留出集上，两种简单的包长判别器对它的准确率为 0.68（默认桶填充为 0.999），平均开销约 8%（桶填充约 4%）。
- 它不参与加密和认证。模型无法加载时连接失败，不会改用其他填充方式。

在 `core` 目录下复现内置模型，或用自己的抓包训练：

```sh
go run ./cmd/cuven-shaper-train -synthetic-target -seed 1 -out shaping/model/default.json
go run ./cmd/cuven-shaper-train -target-pcap target.pcap -port 443 -seed 1 -out my-model.json
```

模型格式、训练方法和完整报告见 [core/shaping/README.md](core/shaping/README.md)。

## 流量混淆

「设置 › 隐私与流量 › 流量混淆」选择混淆强度，默认「平衡」。它让流量分析更难判断访问的内容和连接时机，但不能隐藏服务器地址、连接时长和总流量。加密和认证不受它影响。

### 混淆强度

| 强度 | 做法 | 代价 |
| --- | --- | --- |
| 关闭 | WireGuard 每 25 秒、QUIC 每 10 秒固定保活，不发掩护流量 | 流量最少 |
| 平衡（推荐） | 随机保活：WireGuard 在 10–25 秒没有报文后保活；HTTPS/3 上 4–14 秒没有报文时发一个小的掩护报文。连接建立时（每个配置每 5 分钟至多一次）、空闲 5 秒以上之后（两次至少间隔 15 秒）和约四分之一的新连接开始时，加入一小段掩护流量：上行由客户端发送，下行请中继发送 | 约多用 10%–15% 流量：掩护流量长期不超过真实流量的 15%，另加每个配置一次性的 152 KiB 起始额度和保活；延迟几乎不变 |
| 强 | 平衡的全部做法，掩护更频繁、更长，每个新连接都加入掩护；按最近的报文大小分布持续填补流量间隙；客户端和中继让每个报文随机延迟 0–20 毫秒，顺序不变 | 可多用 50% 以上流量（上限为真实流量的 85%，另加一次性的 896 KiB 起始额度和保活）；每个方向的延迟最多增加 20 毫秒，通话和游戏会受影响 |

- 掩护报文是 v3 的类型 4（`Cover`，见「Cuven Solomon v3 封装」），接收方认证后丢弃，不交给 WireGuard。有数据等待发送，或往返时间超过最低值的 1.5 倍且至少高出 15 毫秒时，掩护报文让路。
- 掩护额度按配置记在扩展的内存中，重连和重新启动隧道不会重新补满，不写入磁盘。
- 下行掩护需要已升级的 Cuven Solomon 服务器：中继授予不超过客户端请求和 `-cover-max-level` 的强度，并按每个会话的上限和 `-cover-max-mbps` 的总速率执行。旧版服务器仍可连接，这时只有较温和的上行混淆，不请求下行掩护，保护状态显示「服务器未升级：仅上行混淆」。
- Hysteria 2 只随机化保活：3–9 秒没有收发报文时发一个 16–120 字节的数据报，标准服务端解析时就丢弃它。HY2 不发其他掩护流量。
- 低数据模式下「强」按「平衡」运行；在蜂窝等计费网络上，「强」请求的下行掩护按「平衡」的规模。
- 「关闭」与早期版本并不逐字节相同：新客户端总在载体请求中发送固定长度的 `Cuven-Client` 头（只在 TLS 内）。

仍存在的风险：

- 各项参数没有针对真实的流量识别系统测量过，效果未经验证；掩护流量的分布和参数随源代码公开，对方可以针对它们设计识别方法。
- 隧道的存在、连接时长和总流量仍然可见。「强」不隐藏突发流量的存在，只改变它的形状；随机延迟主要增加延迟，对隐藏时序的作用有限。
- 限速或丢包会削掉掩护流量，拥塞时掩护也主动让路，这时流量形状接近未混淆的样子。
- WireGuard 约每两分钟重新握手一次，这一节奏仍可观察。
- HY2 只有保活随机化，并固定使用不超过 1280 字节的报文。

## iOS 客户端

应用在主屏幕和 iOS「设置 › VPN」中显示为 Cuven Solomon，隧道扩展为 Cuven Solomon Tunnel；工程、scheme 和包标识符仍沿用 `Cuven`。

未签名的 `Cuven-unsigned.ipa` 由 CI 每次构建并作为构件保留 14 天，不随 Release 发布。未签名的 IPA 不能直接安装，需按「标识符与重签」重签。

### 构建

在 macOS 上安装带 iOS SDK 的 Xcode（CI 使用 Xcode 27.2）、[XcodeGen 2.44.1](https://github.com/yonaskolb/XcodeGen/releases/tag/2.44.1) 和 `core/go.mod` 声明的 Go 工具链。

```sh
./scripts/build-core.sh
xcodegen generate
open Cuven.xcodeproj
```

在 Xcode 为 `Cuven` 和 `CuvenTunnel` 选择同一个开发团队。真机签名需要两个启用 Network Extensions（Packet Tunnel Provider）的 App ID 及对应的描述文件，两者还要有共同的钥匙串访问组。默认标识符为 `dev.cuven.vpn` 和 `dev.cuven.vpn.tunnel`，可换成自己的，只需改 `project.yml`；扩展的标识符为主应用标识符加“.”和后缀。选真机运行 `Cuven` scheme，首次扫描时允许使用相机，并在首次连接时批准系统 VPN 配置。

### iPhone Duo

Cuven Solomon 适配 iPhone Duo（iOS 27.1 及以上）的外屏和内屏：

- 导航使用系统标签栏。iOS 在外屏和内屏横向时把标签栏、导航栏和工具栏放进一条竖直的玻璃栏，内屏竖向时标签栏在底部。只有宽度为常规且系统不显示竖直栏时（iPad、横屏的大屏手机，以及 iOS 27.1 之前的常规宽度），才改用 Cuven Solomon 自己的浮动竖直导航栏：一条玻璃胶囊，顶部是连接状态图形，下面是四个页面按钮，支持 ⌘1–⌘4。此时系统标签栏不显示，两者不会同时出现。保存栏在底部栏上方，或在竖直栏旁的内容底部。
- 布局按可用宽度决定栏数，不依赖设备型号或屏幕尺寸：「连接」足够宽时分两栏（左侧是状态和连接按钮，右侧是服务器和统计），「监控」的统计块按宽度排成 4、2 或 1 列，「服务器」的卡片自适应排列，「设置」保持一栏。每栏限制可读宽度。折叠、展开、旋转和分屏改变大小时，当前页面和各页面的导航位置保持不变。
- iPhone 支持全部四个方向，包括倒置。内屏可能不遵守应用支持的方向，相机预览方向由 `AVCaptureDevice.RotationCoordinator` 决定，始终保持正向；折叠、展开、旋转和分屏改变大小时预览随之调整。高度紧凑时扫描界面把取景框和按钮并排显示。
- 分屏时 iOS 可能暂停相机，可改用「从照片识别」。
- 应用不在前台时遮盖整个窗口，包括扫描界面。

### 标识符与重签

代码里没有写死标识符和团队：

- 隧道扩展的标识符在运行时从应用包的 `PlugIns` 中查找，即类型为 Packet Tunnel 的扩展。
- 钥匙串访问组在运行时根据签名确定，依次尝试 `团队ID.dev.cuven.vpn.shared`（`project.yml` 声明的组）和签名中的第一个钥匙串访问组（重签工具改了组名时）。单独的 `*` 和应用自身的 App ID 组不会使用。
- 签名中的 `团队ID.*`（从描述文件复制的通配授权）是字面组名，系统不展开通配符。两个包都带它时可以使用，但用同一字面授权签名的其他应用（例如共用签名证书时）也能读取其中的密钥，建议两个包都明确使用 `团队ID.dev.cuven.vpn.shared`。
- 应用只能检查自己的签名，无法验证扩展的授权，两个包必须带同一个组。签名中没有可用的组时，保存配置会报“签名缺少共享钥匙串权限”，不会存进扩展读不到的位置。扩展读不到连接密钥时，隧道以“隧道扩展读不到钥匙串中的连接密钥”结束，应用显示 iOS 记录的这次断开原因。

重签需要付费开发者账号，免费账号没有 Network Extensions 权限：

- 主应用和 `PlugIns/CuvenTunnel.appex` 都要签，各用自己的描述文件。
- 扩展的标识符为主应用标识符加“.”和后缀，例如 `com.example.vpn` 和 `com.example.vpn.tunnel`。两个 App ID 都要启用 Network Extensions。
- 两个包的授权（entitlements）都要有 `packet-tunnel-provider` 和相同的 `keychain-access-groups`。

## 配置 Hysteria 2

扫描 `hysteria2://` 或 `hy2://` 链接的二维码，支持 `sni` 和 `pinSHA256` 参数。服务器证书须由 iOS 信任的 CA 签发，或由 `pinSHA256` 固定，此时自签名证书也可使用（见「证书指纹」）。首版支持标准 HY2、TCP、UDP 和证书校验，服务端需启用 UDP 以承载隧道 DNS。含混淆、端口跳跃或跳过证书校验的链接会被拒绝。官方服务端 v2.14.0 在任一 TCP 方向结束时关闭连接，依赖发送端半关闭后继续收结果的应用可选择 Cuven Solomon。 [Hysteria 2 协议规范](https://v2.hysteria.network/docs/developers/Protocol/)

## 配置 Cuven Solomon

建议使用[一键部署](#一键部署服务器)。手动部署时：

1. 在服务端配置 WireGuard，服务端设置 `ListenPort = 51820`，接口 MTU 设置为 `1280`（使用 `wg-quick` 时在 `[Interface]` 中填写 `MTU = 1280`）。为客户端生成独立的 WireGuard 密钥对和预共享密钥，在服务端 Peer 中填入客户端公钥、预共享密钥和客户端分配地址，例如 `AllowedIPs = 10.66.66.2/32, fd66:66::2/128`。为启用的 IP 家族配置服务端转发和出口路由。私有客户端地址应由服务端 NAT 至所选公网出口。使用原生路由 IPv6 时，确保地址属于 VPN 分配的前缀。通过防火墙限制原始 WireGuard 端口至本机，并向客户端开放中继端口的 UDP 和 TCP。
2. 生成封装密钥和证书，启动 HTTPS/3 中继。中继服务器和 iPhone 的系统时间误差需在 90 秒以内，请在服务器上启用 NTP 时间同步。

   ```sh
   cd core
   go build -o cuven-wg-relay ./cmd/cuven-wg-relay
   (umask 077 && ./cuven-wg-relay -generate-key > relay-keys)
   ./cuven-wg-relay -generate-cert -tls-cert cert.pem -tls-key key.pem   # 输出证书指纹
   ./cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -key-file relay-keys \
     -tls-cert cert.pem -tls-key key.pem
   ```

   也可以使用 CA 签发的证书，或用 `-acme-domain` 自动申请（见「中继命令行」）。
3. 用 `-client-payload` 生成客户端二维码，在 iOS 上扫描。可只配置一种 IP 家族，另一种家族的流量在隧道期间被丢弃。重连时需要能访问中继端口。

不带 `-https3` 的原始 UDP 中继（例如 `-listen :51821`）仍可供早期版本保存的配置使用；扫描二维码得到的配置总是使用 HTTPS/3。

### 中继命令行

除下文的伪装站点、限额等参数外，`cuven-wg-relay` 有四个互斥的一次性模式和两个内部模式，每个模式不接受与它无关的参数：

- `-generate-key`：输出一个新的封装密钥。
- `-generate-cert -tls-cert 文件 -tls-key 文件`：写入新的自签名 ECDSA P-256 证书（0644，CN 为 `localhost`，有效期 10 年）和 PKCS#8 私钥（0600），并输出证书指纹。证书默认不含任何名称，可用可重复的 `-cert-ip IP` 和 `-cert-dns 域名` 添加。任一文件已存在时拒绝；`-force` 原子替换两者，替换后的文件属于运行命令的用户，需要时再改属中继用户。
- `-print-pin -tls-cert 文件`：输出文件中第一张证书（叶证书）的指纹。
- `-client-payload`：输出一行 `CUVEN1:` 文本。公开值用参数给出：`-payload-host`（数值 IP）、`-payload-port`（默认 443）、`-payload-sni`、`-payload-pin`（两者至少一个）、`-payload-name`、`-payload-address`（可重复）和 `-payload-server-public-key`。密钥只从文件读取：`-payload-private-key-file`、`-payload-preshared-key-file`（可选）和 `-payload-relay-key-file`（只含一个密钥）。密钥文件须为普通文件，不对属组和其他用户开放任何权限，内容为一个标准 Base64 密钥，可带一个换行，`wg genkey`、`wg genpsk` 和 `-generate-key` 的输出都可直接使用。错误信息不包含密钥。
- `-enroll-helper`（内部）：设备登记助手，由 `cuven-enroll.socket` 为每个连接启动，在标准输入输出上处理一个登记请求，不接受其他参数。
- `-enroll-admin [-root 目录] [-lock-fd N] 操作 [参数] [名称]`（内部）：`cuvenctl` 用它执行多设备二维码和设备的操作（`recover`、`code-add`、`code-show`、`code-open`、`code-close`、`code-revoke`、`device-revoke`、`code-list`、`list`、`counts`）。`-lock-fd` 是调用方已加锁的 `/etc/cuven/lock` 的描述符，使用前会核对它确实是该文件；`-root` 只供测试使用。

`-tcp-carrier`（默认开启）在 `-tcp-decoy` 的 TCP 端口上提供 TCP 备用通道（见「TCP 备用通道」）。显式写 `-tcp-carrier=true` 却关闭 `-tcp-decoy` 或不带 `-https3` 时报错，默认值不会引起报错。`-cover-max-level`（0–2，默认 2）是中继最多授予的混淆强度，`-cover-max-mbps`（1–10000，默认 32）限制所有会话下行掩护流量的总速率（Mbit/s），两者都需要 `-https3`。一键部署使用这些默认值，安装脚本和服务的命令行不变。

`-acme-domain 域名` 让中继从 ACME CA（默认 Let's Encrypt）申请并自动续期该域名的证书，二维码用 `-payload-sni` 携带域名。它需要 `-https3`，不能与 `-tls-cert`/`-tls-key` 同用，`-tcp-decoy` 须开启且 `-listen` 使用 443 端口：验证使用 TCP 443 上的 TLS-ALPN-01，不需要 80 端口。域名须已解析到本机。`-acme-cache 目录` 默认为 `$STATE_DIRECTORY/acme`（systemd 的 `StateDirectory=`），`-acme-email` 可选，`-acme-directory` 用于其他 CA（须为 https）。中继启动时申请证书，到期前约 30 天自动续期，只为该域名签发，不带 SNI 或使用其他名称的握手失败。此模式下 TCP 伪装站点接受 TLS 1.2 及以上（CA 可能用 TLS 1.2 验证），HTTP/3 中继仍只用 TLS 1.3。使用即表示接受 CA 的服务条款。

手动添加客户端的示例（服务端接口为 `wg0`）：

```sh
umask 077; d=$(mktemp -d)
wg genkey > "$d/k"; wg genpsk > "$d/psk"; ./cuven-wg-relay -generate-key > "$d/rk"
wg set wg0 peer "$(wg pubkey < "$d/k")" preshared-key "$d/psk" allowed-ips 10.66.66.2/32,fd66:66::2/128
cat "$d/rk" >> relay-keys   # 然后重启中继
./cuven-wg-relay -client-payload -payload-host 203.0.113.10 \
  -payload-pin "$(./cuven-wg-relay -print-pin -tls-cert cert.pem)" -payload-name iphone \
  -payload-address 10.66.66.2/32 -payload-address fd66:66::2/128 \
  -payload-server-public-key "$(wg show wg0 public-key)" \
  -payload-private-key-file "$d/k" -payload-preshared-key-file "$d/psk" -payload-relay-key-file "$d/rk" |
  tr -d '\n' | qrencode -t ANSIUTF8 -l L
shred -u "$d"/*; rmdir "$d"
```

### 中继密钥与连接限制

`-key-file` 每行一个标准 Base64 的 32 字节密钥，`#` 开头的行为注释，HTTPS 中继最多 256 个，原始 UDP 中继最多 32 个。文件须为普通文件，不得有属组写、执行权限或其他用户的任何权限；属组可读（`0640`）时文件必须属于 root，所以 `root:cuven-relay 0640` 和 `0600` 都可以，`0644` 或属于中继用户的 `0640` 被拒绝。中继还读取 systemd 凭据 `$CREDENTIALS_DIRECTORY/cuven-relay-key`（格式相同，可用 `LoadCredential=cuven-relay-key:/etc/cuven/relay-keys` 提供）和环境变量 `CUVEN_RELAY_KEY`，几处来源的密钥合并使用。建议每台设备一个密钥：用 `./cuven-wg-relay -generate-key >> relay-keys` 追加，删除对应行并重启中继即可吊销。中继日志不记录密钥和客户端地址。勿把密钥写入仓库。

`-enroll-key-file` 列出多设备二维码的密钥（格式和权限规则同 `-key-file`，最多 64 个，需要 `-https3`），`-enroll-socket`（默认 `/run/cuven-enroll.sock`）是登记助手的套接字。同一个密钥不能同时出现在两个文件中；有多设备二维码时可以没有中继密钥，两者都没有时中继拒绝启动。收到 SIGHUP（`systemctl reload`）时中继重新读取两个文件和其他密钥来源，校验通过才替换，已删除密钥的会话立即断开，其他会话不受影响；失败时保留原来的密钥并记录原因。每次启动和重新读取后，中继把结果、两个文件内容的 SHA-256 和密钥数量写入 `$STATE_DIRECTORY/reload-status`（一键部署为 `/var/lib/cuven-relay/reload-status`），`cuvenctl` 据此确认。

`-max-peers`（默认 0：HTTPS 中继为 512，原始 UDP 中继为 64，最多 1024）限制并发会话（HTTP/3 和 TCP 备用通道共用），`-max-peers-per-ip`（默认 16）限制每个 IPv4 地址或 IPv6 /64 的会话和 HTTPS/3 连接数：同一公网 IP 后最多 16 台设备同时连接，家用路由器重启后超出的设备要等旧连接超时（约 30 秒）才能连上。`-max-sessions-per-key`（默认 0 不限，一键部署为 4，需要 `-https3`）限制每个封装密钥的并发会话数，新会话会关闭该密钥最早的会话。新会话在本机 WireGuard 回复前视为未确认，5 秒内未确认即被清除；会话数满时先清除最早的未确认会话。

原始 UDP 中继只用会话自己的密钥解开来自该会话地址的报文。来自其他地址的报文要逐个密钥试解密，新会话和探测还要占用防重放缓存，因此两者都按来源限速：每个 IPv4 地址或 IPv6 /64、每个 IPv4 /24 或 IPv6 /48 以及全体来源各有上限，单个来源用完额度不影响其他来源（速率随 `-max-peers-per-ip` 调整）。某个会话已转发过的 WireGuard 数据从其他地址重放时直接丢弃。WireGuard 已确认的会话，其健康探测使用单独的防重放缓存，每个会话每秒 1 个（可突发 4 个），所以大量重放或新连接不会让已连接的设备探测失败。来源很多的洪泛仍可在持续期间耗尽全体额度，使新设备暂时连不上。

### HTTPS/3 载体与伪装站点

扫描二维码得到的 Cuven Solomon 配置总是使用 HTTPS/3 载体：客户端通过 TLS 1.3 和 HTTP/3 CONNECT-UDP 承载 v3 报文，按二维码中的证书指纹或证书域名认证中继。使用 CA 签发的证书时：

```sh
./cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -key-file relay-keys \
  -tls-cert /path/to/fullchain.pem -tls-key /path/to/privkey.pem -decoy-url https://www.example.com
```

每个封装密钥对应一个由密钥派生的 CONNECT-UDP 路径。路径或认证不符的请求和其他所有请求都交给伪装站点：`-decoy-url` 反向代理到指定的 http 或 https 源站，`-decoy-dir` 提供静态文件目录（不列出目录），两者都不设时一律返回空 404。`-tcp-decoy` 随 `-https3` 默认开启，在 `-listen` 的同一地址和端口上以 TCP TLS 提供同一伪装站点和 TCP 备用通道，并用 `Alt-Svc` 宣告 HTTP/3，因此需同时开放该端口的 UDP 和 TCP。QUIC 握手空闲 5 秒即放弃。HTTP/3 连接没有进行中的请求 60 秒后被关闭，请求头须在 10 秒内收齐，始终未认证的连接最长保留约 1 小时（±10%），所以浏览伪装站点的访问者不会像早期版本那样在固定的 5 秒后被断开。连接总数不超过 `-max-peers` 加 32，同一 IPv4 /24 或 IPv6 /48 的未认证连接不超过每 IP 上限的 4 倍；通过地址验证的新连接遇到这些上限时，先关闭没有进行中请求的未认证连接（最早的优先），没有时再取代已服务至少 1 秒、仍未认证的最早连接。负载较高或单个地址达到上限时，要求 QUIC 地址验证（Retry）：只有未认证的连接占用了约四分之一的未认证名额后才要求 Retry，已认证的设备不计入，所以大量设备在线时重连无需多一次往返。正在登记的设备的连接短时间内不会被新连接挤掉。 [HTTP CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298)

### TCP 备用通道

所在网络阻断或严重限速 UDP 时，Cuven Solomon 改用 TCP 备用通道。它与伪装站点共用中继的 TCP 端口（一键部署为 TCP 443），不需要新的端口、参数或二维码：

- 客户端用 uTLS 发出 Chrome 133 的 ClientHello，要求 TLS 1.3 和 h2，按二维码中的证书指纹或域名认证中继。随后在一个按密钥派生路径的 HTTP/2 POST 流上，用 RFC 9297 的 DATAGRAM 胶囊承载同样的 v3 报文。认证与 HTTPS/3 相同，是绑定 TLS 导出密钥的 HMAC，但标签不同，两种载体的令牌和封装密钥不能互换。客户端不发 HTTP/2 PING，判断连接是否存活用的是内核的 TCP 计数。
- 未认证的请求照常交给伪装站点。形似载体请求（带 `Capsule-Protocol: ?1` 的 POST）但路径或认证不符时也交给伪装站点，回应与不带该头的同一请求相同，探测者无法据此认出中继；转发给源站的请求会去掉所有 `Cuven-` 开头的头以及 `Authorization` 和 `Capsule-Protocol`。
- TCP 端口最多 512 个连接，每个 IPv4 地址或 IPv6 /64 最多 32 个，同一 IPv4 /24 或 IPv6 /48 中未承载过已认证载体的连接最多 128 个。新连接遇到这些上限时，取代已存在至少 1 秒、未承载过已认证载体、也不在登记设备的最早连接（没有进行中请求的优先），所以未认证的连接挤不掉 TCP 备用通道。每个 TCP 连接最多同时处理 16 个请求。
- 选择：先试 QUIC，稍后（0.3 秒或 3 倍往返时间中较大者，带 ±25% 随机抖动）并行连接 TCP，先完成握手的一方胜出，相差不到 50 毫秒时选 QUIC。用 TCP 期间，约 30 秒后（随机抖动，之后逐次加倍，最长 10 分钟）在后台重试 QUIC，成功即切回；QUIC 持续正常 5 分钟后退避才复位，以免来回切换。QUIC 在最近三个 10 秒窗口内发出至少 300 个报文且丢包超过 20% 时视为被限速，改试 TCP。
- 旧版中继没有 TCP 备用通道：QUIC 认证成功而 TCP 请求被拒绝（伪装站点的非 200 回应）或 4 秒内没有回应时，客户端把 TCP 记为不支持，1 小时内不再尝试；中继在 HTTP/3 上宣告支持后立即恢复。

### 会话接管

新客户端在每个载体请求中带一个会话标识，由封装密钥和 WireGuard 私钥派生，只在 TLS 内发送。同一密钥和标识的新载体通过认证后，中继在 2 秒后关闭旧载体，旧会话的名额随即释放，所以核内重连不会长时间占用两个名额。同一密钥和标识在 60 秒内接管超过 3 次时，中继对它停止接管 10 分钟，其间新旧会话并存，与旧版中继相同。接管记录按封装密钥分别限量，某个密钥的记录已满时，该密钥的新会话不接管旧会话。

同一个单设备二维码导入两台设备时，两台设备会互相接管，60 秒内超过 3 次后服务器停止接管 10 分钟。多台设备请使用多设备二维码（`cuvenctl code add`），或每台设备一个单设备二维码（`cuvenctl add-client`）。

### 旧版封装

新客户端只使用 v3，v3 中继也不接受旧客户端，因此客户端与中继需一起升级。尚未升级的旧客户端需要以 `-envelope-version 1` 或 `-envelope-version 2` 启动的原始 UDP 中继，中继启动时记录警告：v1 带明文标记，两者都没有时间戳，防重放较弱。过渡期可在另一端口另起一个旧版本中继。HTTPS/3 只支持 v3。

### Cuven Solomon v3 封装

每个 UDP 报文是 24 字节随机 nonce 加 XChaCha20-Poly1305 密文，两个方向的密钥由 HKDF-SHA256 从封装密钥分别派生。报文类型、Unix 时间戳、长度和随机填充都在密文内，线上没有明文标记或版本号。接收方拒绝时间戳与本机时钟相差超过 90 秒的报文。中继另用按时间分代的 nonce 缓存拒绝重放的探测和新会话报文，每个 nonce 至少保留 182 秒（时间戳只精确到秒，报文最长约 181 秒内仍算新鲜），服务器墙上时钟回拨时最多再多保留 180 秒；探测应答的大小独立选择。

报文类型 4（`Cover`，只用于 v3，两个方向都有）是掩护报文：接收方认证后丢弃，不交给 WireGuard，不在中继上创建上游套接字，也不刷新会话的空闲计时。负载开头是 1 或 9 字节的正文（接收方最多读 9 字节）：第 0 字节为标志，位 0 `REQUEST` 只由客户端发出；带 `REQUEST` 时，第 1–2 字节是请中继下发的掩护报文数（1–2000），第 3–4 字节是下行时间窗的瑞利分布尺度（50–20000 毫秒），第 5–6 字节是开始前的延迟（0–10000 毫秒），第 7 字节是大小组合（0 多为大报文，1 混合，2 多为小报文），第 8 字节保留为 0，多字节字段为大端序。任一字段超出范围的请求整个忽略，有效请求按中继的上限截短。掩护报文按同样负载长度的 Data 报文选择大小，在密文内填充，大小策略（桶填充和神经整形）看不到类型 4。旧版客户端和中继静默丢弃不认识的类型。

固定开销 47 字节，WireGuard 报文最长 1405 字节，UDP 负载不超过 1452 字节。默认填充把报文补到 96、128、192、256、384、512、768、1024、1232、1360、1452 字节中够用的最小一档，并以 1/4 的概率取更大一档。低路径 MTU 的网络可能需要使用 HY2。

中继只有在认证外层报文后才会转发到本机 WireGuard。客户端先确认中继可达，再等待 WireGuard 完成对端认证；之后每隔 15 到 35 秒（随机）探测一次中继，WireGuard 握手超过 200 秒未更新即重连，时长取单调时钟和墙上时钟中较大者，因此 iPhone 休眠期间也计入。客户端作为当前密钥的响应方且恰好丢失一个保活包时，正常的握手间隔可能略超过 200 秒，这时会多一次重连。标准 WireGuard 客户端需要连接原生 WireGuard 端口。 [WireGuard 协议](https://www.wireguard.com/protocol/)

## 仍可被观察的信息

- 接入网络能看到服务器 IP 和端口、连接时间、流量时序、包数和总量。填充只隐藏单个报文的确切长度。
- HY2 和 HTTPS/3 载体的 QUIC/TLS 握手特征来自 quic-go，HTTP/3 的 SETTINGS 宣告支持 CONNECT 和数据报。保活在混淆强度为「关闭」时间隔固定，其他强度下随机（见「流量混淆」）。早期版本保存的原始 UDP 配置在空闲时会在最后一次收到中继报文后 5 到 10 秒发出一次探测（流量混淆开启时每轮间隔为 3–7 秒随机），用来及时发现断线。
- TCP 回退可见：UDP 受阻时，同一 IP 和端口上出现一条长时间的 TLS 连接，ClientHello 类似 Chrome 133。这一指纹会随 Chrome 更新逐渐过时，只随经过审阅的 uTLS 升级更新。重连时 QUIC 和 TCP 可能并行尝试，落选的 TCP 连接空闲 2–8 秒后关闭。
- TLS 会话票据和 QUIC 地址令牌让重连更快，服务器可据此关联同一设备的多次连接；不使用 0-RTT。
- WireGuard 约每两分钟重新握手一次；连接时长和总流量都可见。
- 中继的连接上限和每 IP 限制可以从外部探测到。
- 二维码只带指纹、不带域名时，客户端直接连接 IP，握手中没有服务器名称。使用自签名证书时，任何人连接 TCP 443 都会看到 CN 为 `localhost`、不含名称的自签名证书，一键部署时还会看到空的 404 站点，与常见网站不同。使用域名时，域名以明文出现在 TLS 握手中，公共 CA 签发的证书会记入公开的证书透明度日志。
- 目标网站看到 VPN 出口 IP，并可结合 IP 归属及浏览器信号识别访问。所选 DNS 服务（默认 Cloudflare）能看到查询内容，权威 DNS 看到的是该服务的地址，可能与网站看到的 VPN 出口不同。

## 依赖与供应链

Cuven Solomon 自行实现了 HY2 客户端协议、Cuven Solomon v3 封装和中继（重放缓存、准入控制、伪装站点）、`CUVEN1` 二维码格式、隧道流管理和包过滤、入站状态过滤、整形模型及训练工具、一键部署脚本，以及 iOS 应用。密码学原语、TLS、QUIC、HTTP/2、TCP/IP 栈、WireGuard 和 ACME 使用经过广泛审计的现有实现：Go 标准库、golang.org/x/crypto（包括 `acme/autocert`）、golang.org/x/net（`http2`）、quic-go、uTLS、wireguard-go 和 gVisor，没有自行重写。

TCP 备用通道使用 uTLS v1.8.2。它是 crypto/tls 的分支，只负责 ClientHello 的外观和中继的证书认证，隧道的加密不依赖它：WireGuard 端到端加密，v3 封装另需封装密钥。uTLS 解压证书用到 brotli v1.3.0 和 klauspost/compress v1.20.4；HTTP/2 来自 golang.org/x/net/http2，套接字选项来自 golang.org/x/sys。CI 的 govulncheck 覆盖这些模块。

`core/vendor` 保存全部第三方 Go 模块的源码，版本由 `go.mod` 和 `go.sum` 固定。安装 `go.mod` 声明的 Go 工具链后，构建和测试默认只读取 `core/vendor`，不需要联网。升级依赖时运行 `go get 模块@版本`、`go mod tidy` 和 `go mod vendor`，并审阅 `vendor` 的差异。`scripts/build-core.sh` 用 vendor 中的源码构建 gomobile；gomobile bind 不能在 vendor 模式下运行，因此改从模块缓存读取相同版本，先用 `go mod verify` 按 `go.sum` 校验，并以 `-mod=readonly` 禁止改写 `go.mod` 和 `go.sum`。

GitHub Actions 的 CI：

- 核心：`go mod verify`、vendor 一致性检查（重新生成 `core/vendor` 后不得有任何差异）、`go test -race`（包括开源许可列表是否过期的检查）、`go vet`、两个命令行工具的构建、固定为 v1.10.0 的 `govulncheck`，以及全部 shell 脚本的 shellcheck。
- VPS：在 Ubuntu 24.04 上运行部署脚本的测试，再用一键部署脚本真实安装（自签名证书），检查服务和 TCP 443 上的 TLS 伪装站点，用端到端测试经中继连接（HTTPS/3、「强」混淆加神经整形；再阻断本机 UDP 443，经 TCP 备用通道以「平衡」连接），吊销后确认同一二维码在 HTTPS/3 和 TCP 上都被拒绝；然后检查登记助手的权限和沙箱、启动后立即重新加载中继、用一个多设备二维码同时登记并连接两台设备、经 TCP 再次登记、吊销一台设备而另一台保持连接、吊销二维码，最后卸载并确认没有残留。
- iOS：用 Xcode 27.2 构建设备目标，构建成功后立即打包成未签名 IPA 并上传为构件（不等测试），然后在 iPhone Duo 模拟器（iOS 27.2）上运行单元测试。

推送 `v*` 标签或手动指定标签时，发布工作流构建 Linux amd64 和 arm64 中继、写入版本号的 `cuven-install.sh` 和 `cuvenctl`，生成 `SHA256SUMS` 后发布到 GitHub Release，不需要 macOS 编译机。带后缀的标签（例如 `v1.2.3-rc.1`）发布为预发布版本，不会成为一键部署默认下载的最新版本。Actions 按提交哈希固定，令牌默认只有读取权限，只有发布任务可写入 Release。互操作测试使用的官方 Hysteria 二进制按版本和 SHA-256 校验。

## 测试

```sh
cd core
go test -race ./...
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

若通过 `CUVEN_HYSTERIA_BIN` 提供官方 Hysteria 2 二进制文件，Go 测试还会拉起回环地址上的官方服务端验证互操作，包括「平衡」下的随机保活（`core/hy2/keeper_interop_test.go`：空闲 40 秒不断开，保活数据报被服务端丢弃，隧道 DNS 照常可用）。

`core/wg/integration_test.go` 在进程内把客户端、两种载体、中继和流量混淆放在一起测试：HTTPS/3 上的「强」和神经整形、不授予掩护的中继、阻断 QUIC 后改用 TCP 再切回、「强」下切换载体时报文保持顺序，以及核内重连后的会话接管。

`bash scripts/vps/test/run.sh` 在假根目录中用替身命令测试安装脚本和 `cuvenctl`（包括多设备二维码、设备吊销、名称冲突、重新加载确认、密钥文件权限和事务恢复），不需要 root、systemd 或网络。在已部署的服务器上可运行端到端测试：它解码二维码文本，经 HTTPS/3 中继建立隧道，ping 10.66.66.1（有 IPv6 地址时还有 fd66:66::1），并经隧道以 TCP 和 TLS 访问中继的伪装站点。`CUVEN_E2E_EXPECT=revoked` 改为要求中继拒绝该密钥（错误包装 `wg.ErrRelayRejected`）；既没有密钥也没有多设备二维码时中继会停止，所以吊销检查时还需另有一个客户端或二维码。另有五个变量：

| 变量 | 取值 | 作用 |
| --- | --- | --- |
| `CUVEN_E2E_CARRIER` | `auto`（默认）、`https3`、`tcp` | 允许的载体：自动选择，或只用其中一种 |
| `CUVEN_E2E_WANT_CARRIER` | 空、`https3`、`tcp` | 连接后要求使用该载体 |
| `CUVEN_E2E_OBFUSCATION` | `0`（默认）、`1`、`2` | 混淆强度；为 1 或 2 时要求中继授予同一强度，为 2 时要求 15 秒内收到中继的掩护流量 |
| `CUVEN_E2E_SHAPING` | 空、`neural` | 使用神经网络报文大小整形 |
| `CUVEN_E2E_HOLD_FILE` | 文件路径 | 连接检查后输出 `holding the tunnel` 并保持隧道，直到该文件出现（最多 3 分钟），3 秒后在同一隧道上再次 ping 和访问伪装站点，要求隧道未断开且载体没有重连，用于检查吊销另一台设备不影响本设备 |

多设备二维码的端到端测试 `TestVPSEnrollEndToEnd` 用 `CUVEN_E2E_ENROLL_CODE`（`cuvenctl code add 名称 --payload-only` 的输出）和 `CUVEN_E2E_DEVICE_DIR`（0700 目录，测试在其中保存设备 a 和 b 的私钥、名称和登记得到的 `wg` 二维码文本）运行，`CUVEN_E2E_CARRIER` 同上，`CUVEN_E2E_ENROLL_EXPECT` 选择检查：

| 取值 | 检查 |
| --- | --- |
| `enroll`（默认） | a 和 b 同时登记，都是新设备且名称、地址不同；a 再次登记得到相同的结果；第三台设备收到「已满」；然后 a 和 b 同时连接，各自经自己的隧道 ping 并访问伪装站点 |
| `existing` | a 和 b 再次登记，名称不变 |
| `device-revoked` | a 被拒绝（设备已吊销），b 照常再次登记 |
| `code-revoked` | a、b 和一台新设备都收到「已吊销」 |

CI 依次检查：两台设备用同一个二维码同时登记并连接；阻断 UDP 443 后经 TCP 备用通道再次登记；吊销一台设备时另一台保持连接；吊销二维码及其设备。
在服务器上用 `sudo iptables -I OUTPUT -o lo -p udp --dport 443 -j DROP` 阻断本机的 UDP 443 后以 `CUVEN_E2E_WANT_CARRIER=tcp` 运行，可检查 TCP 备用通道，结束后用 `-D` 删除该规则。

```sh
p=$(sudo cuvenctl add-client e2e --payload-only)
(cd core && CUVEN_E2E_PAYLOAD="$p" go test -count=1 -run TestVPSEndToEnd -v ./wg/)
sudo cuvenctl remove e2e
(cd core && CUVEN_E2E_EXPECT=revoked CUVEN_E2E_PAYLOAD="$p" go test -count=1 -run TestVPSEndToEnd -v ./wg/)

umask 077; c=$(sudo cuvenctl code add family --max 2 --expires 1h --payload-only); d=$(mktemp -d)
(cd core && CUVEN_E2E_ENROLL_CODE="$c" CUVEN_E2E_DEVICE_DIR="$d" go test -count=1 -run TestVPSEnrollEndToEnd -v ./wg/)
sudo cuvenctl code revoke family --devices --yes; rm -rf "$d"
```

`go test ./cmd/cuven-licenses` 检查 `ios/App/Resources/OpenSourceLicenses.json` 与 `core/vendor` 中链接的模块一致，并检查许可证分类；过期时运行 `scripts/gen-licenses.sh`。

iOS 单元测试（`CuvenTests`，使用与 Go 相同的 `CUVEN1` 测试向量）由 `Cuven` scheme 运行，另覆盖协议选项的推导（`ProtocolChoiceTests`）、隧道统计的解码和速率计算，以及状态通知的状态机、设置编码、设置重发规则和提醒次数限制；没有界面测试，布局、方向和 iPhone Duo 折叠/展开效果直接在真机上看。签名、系统 VPN 权限、相机扫码、Wi-Fi 和蜂窝切换、后台重连及应用兼容性需要在 iPhone 上验证。核心回环测试的握手时间无法代表公网首连或移动网络吞吐。

状态通知还有几项只能在真机上确认，发布前检查：

- 断网期间（扩展已加载 UserNotifications），在 Xcode 中测量隧道扩展的 dirty memory，应远低于 Packet Tunnel 扩展 50 MB 的内存上限。
- 在控制中心或 iOS“设置”中断开 VPN 时，iOS 报告给扩展的停止原因（`NEProviderStopReason`）。扩展目前把 `.none` 按“被系统断开”处理，发布前据此确认或修改。
- 应用没有运行时（例如已从多任务界面关闭），扩展发出的通知能否送达。

多设备二维码还有几项只能在真机上确认（不阻止合并）：

- 在 iPhone 上扫描多设备二维码：设备完成登记，得到的配置能连接。
- 删除并重装应用后再次扫描同一个二维码：沿用原来的名额（钥匙串中的设备身份保留）。
- 局域网内的服务器会触发本地网络权限提示，并显示更新后的说明。
- 开启始终开启并已连接时，经隧道登记可以完成；没有变化的再次扫描不会重启隧道。
- 测量 `CuvenEnroll.xcframework` 带来的应用体积增长。

WireGuard® 是 Jason A. Donenfeld 的注册商标。
