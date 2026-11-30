# Cuven VPN

面向 iOS 17 及以上的双协议 VPN 客户端。Cuven 使用原生 SwiftUI 和 Network Extension，在 Packet Tunnel 扩展中批量收发 IP 包。

| 协议 | 客户端管线 | 服务端 |
| --- | --- | --- |
| Hysteria 2 | Cuven 实现 HTTP/3 认证、TCP 流和 UDP 会话封装，使用 quic-go 和 gVisor TCP/IP 栈 | 标准 Hysteria 2 服务端，需有受信任的 TLS 证书 |
| Cuven WG | Cuven v3 封装经 UDP 或 HTTP/3 CONNECT-UDP 承载 WireGuard 报文，使用内存 TUN 直接转发 IP | Cuven 中继和同机 WireGuard 服务端 |

两种协议各保存一份配置。普通模式下启用自动回退后，首选协议在启动阶段连接失败时会尝试另一份配置，智能模式的回退见下文。HY2 的严格后量子模式要求服务端支持 TLS 1.3 的 X25519MLKEM768，并保持使用 HY2。Wi-Fi、蜂窝网络和所有网络可分别作为 iOS 按需连接条件。手动断开会暂停自动连接，保存设置或手动连接可恢复。

自定义 DNS 随隧道生效。未启用加密 DNS 时默认使用 Cloudflare 公共 DNS（1.1.1.1），查询经隧道以明文发往 Cloudflare。阻止局域网访问使用 iOS 路由与客户端过滤，仅在隧道期间生效。防绕过使用 iOS 的 `includeAllNetworks`，新配置默认开启，系统定义的流量例外仍适用。无论局域网开关如何，发往环回、未指定地址、链路本地（169.254.0.0/16、fe80::/10，包括 169.254.169.254 这类元数据地址）、组播、广播和 0.0.0.0/8 的报文都在隧道内丢弃，这些 IPv4 地址的 IPv4 映射形式、NAT64 知名前缀 64:ff9b::/96 形式，以及本地用途前缀 64:ff9b:1::/48 中以末 32 位嵌入的形式同样丢弃。隧道接口的占位地址每次启动时随机取自 198.18.0.0/15 和 fd00::/8：HY2 的接口地址都是占位地址；Cuven WG 使用配置的隧道地址，只有未配置地址的 IP 家族使用占位地址。应用编辑服务器设置时需要先断开连接。 [Apple VPN 路由文档](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)

私钥、封装密钥和 HY2 凭据保存在共享钥匙串。HY2 的服务器地址、端口或 TLS 服务器名称改变后需重新输入凭据，旧凭据不会发往新服务器。「删除配置和密钥」移除系统 VPN 配置并删除钥匙串中两种协议的全部凭据；系统 VPN 配置已不存在时，应用启动会清理残留的密钥。导入链接使用粘贴按钮或不显示内容的输入框，粘贴 HY2 链接后清空剪贴板。应用不在前台时界面被遮盖。

## 断线后保持阻断

隧道建立并安装路由后，Cuven 在任何模式下都不会因连接失败自行结束隧道：保留路由，丢弃流量，并按 1、2、4、8、16、30 秒的间隔重连，直到恢复、用户断开或 iOS 结束扩展。尚未安装路由的启动阶段失败会报告给系统。

## 高安全模式

高安全模式启用 iOS 全流量策略、局域网阻止和隧道内 HTTPS DNS。默认使用 Cloudflare（cloudflare-dns.com），可填写自建 HTTPS 解析器 URL 和该解析器的公网 IPv4 或 IPv6 地址。解析器身份由 HTTPS 证书校验。Cuven 拦截应用直接发送的明文 DNS（53）、LLMNR（5355）和发往单播地址的 mDNS（5353）。Cuven WG 只放行对本机已发出流量的入站回包，以及引用这些流量的 ICMP 错误。入站报文不延长流的有效期：TCP 流在本机 5 分钟没有发出报文后失效，UDP 为 2 分钟，此后服务器主动推送的数据（例如长时间安静的 WebSocket、SSH 会话或 IMAP IDLE）会被丢弃，直到本机再次发送。普通模式不做这项过滤：经服务端能到达隧道地址的主机可以向设备发送未经请求的入站报文。

VPN 服务器需填写数值 IP，以免在连接前解析服务器域名。HY2 和 Cuven WG 的 HTTPS/3 载体可单独填写证书域名。高安全模式使用所选协议，跨协议回退暂停。

WebRTC 的 STUN/TURN 和普通应用 UDP 随 VPN 路由。站点获得的是实际出口映射。浏览器仍可能公开本机候选地址，VPN 无法更改第三方浏览器的候选列表。早期版本的「阻止应用 UDP」设置已移除，保存过该设置的用户会看到一次提示。DHCP、部分运营商及伴随设备流量仍适用 iOS 系统例外。应用与目标站之间的内容加密由 HTTPS 等应用协议负责。 [Apple 全流量路由文档](https://developer.apple.com/documentation/networkextension/nevpnprotocol/includeallnetworks)

## 智能模式

智能模式是 Cuven 最严格的配置，开关位于「连接设置」顶部。它包含高安全模式的全部限制，另外强制：

- HY2 只接受 TLS 1.3 的 X25519MLKEM768 后量子混合密钥交换；
- Cuven WG 使用 HTTPS/3 载体；
- 自动回退只在两份配置都是智能模式时可用。扩展按本机以往各协议的成功和失败次数选择起始协议（Beta-Bernoulli 汤普森采样，每记录一次结果，已有计数先乘 0.9 衰减，只保存计数，不保存地址），启动失败时尝试另一份配置，连续三次重连失败后保留路由并切换协议。所在网络可以通过阻断一种协议促使切换。

被强制的开关在开启智能模式后隐藏。证书指纹不强制，建议填写。加密仍由标准 TLS 1.3、QUIC 和 WireGuard 完成，智能模式不引入新的密码学，也不隐藏下文列出的可观察信息。

## 证书指纹

HY2 和 Cuven WG 的 HTTPS/3 载体可填写「证书 SHA-256 指纹」，即服务器叶证书 DER 编码的 SHA-256，64 位十六进制，可用冒号或空格分隔，不区分大小写。证书仍须通过 iOS 的常规信任和域名校验，指纹是额外条件；不匹配时 TLS 握手中止，认证信息不会发出。可在服务器上计算：

```sh
openssl x509 -in fullchain.pem -noout -fingerprint -sha256
```

HY2 链接可用 `pinSHA256` 参数携带指纹，例如 `hysteria2://凭据@203.0.113.10:443/?sni=vpn.example.com&pinSHA256=AB:CD:…`。指纹绑定证书本身，证书续期后需同步更新客户端，否则无法连接。

## 实验性报文大小整形

智能模式下的 Cuven WG 可开启「报文大小整形（实验性）」，默认关闭。开启后，一个小型神经网络为客户端发往中继的每个 v3 报文选择填充后的大小，使大小分布接近模型的目标分布。它的限制：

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

## 构建 iOS 客户端

在 macOS 上安装带 iOS SDK 的 Xcode、[XcodeGen 2.44.1](https://github.com/yonaskolb/XcodeGen/releases/tag/2.44.1) 和 `core/go.mod` 声明的 Go 工具链。

```sh
./scripts/build-core.sh
xcodegen generate
open Cuven.xcodeproj
```

在 Xcode 为 `Cuven` 和 `CuvenTunnel` 选择同一个开发团队。真机签名需要两个启用 Network Extensions（Packet Tunnel Provider）的 App ID 及对应的描述文件，两者还要有共同的钥匙串访问组。默认标识符为 `dev.cuven.vpn` 和 `dev.cuven.vpn.tunnel`，可换成自己的，只需改 `project.yml`；扩展的标识符须以主应用的为前缀。选真机运行 `Cuven` scheme，并在首次连接时批准系统 VPN 配置。

### 标识符与重签

代码里没有写死标识符和团队：

- 隧道扩展的标识符在运行时从应用包的 `PlugIns` 中查找，即类型为 Packet Tunnel 的扩展。
- 钥匙串访问组在运行时根据签名确定。依次尝试 `团队前缀.dev.cuven.vpn.shared`（`project.yml` 声明的组，标准描述文件的 `团队ID.*` 也允许），以及签名中的第一个钥匙串访问组（重签工具改了组名时）。应用自身的 App ID 组扩展读不到，不会使用。
- 签名中没有可共享的钥匙串访问组时，保存配置会报“签名缺少共享钥匙串权限”，不会存进扩展读不到的位置。

CI 的 iOS 任务会上传未签名的 `Cuven-unsigned.ipa`，保留 14 天，不能直接安装。需用付费开发者账号重签，免费账号没有 Network Extensions 权限：

- 主应用和 `PlugIns/CuvenTunnel.appex` 都要签。
- 两个 App ID 都要启用 Network Extensions。
- 重签工具可把标识符改成描述文件里的 App ID，例如 `com.example.vpn` 和 `com.example.vpn.tunnel`。
- 授权（entitlements）中要有 `packet-tunnel-provider` 和 `keychain-access-groups`；使用描述文件自带的授权即可。

## 配置 Hysteria 2

输入服务器地址、端口、认证凭据，以及可选的 TLS 服务器名称和证书指纹，或导入 `hysteria2://`、`hy2://` 链接（支持 `sni` 和 `pinSHA256` 参数）。首版支持标准 HY2、TCP、UDP 和证书校验，服务端需启用 UDP 以承载隧道 DNS。含混淆、端口跳跃或跳过证书校验的链接会被拒绝。官方服务端 v2.14.0 在任一 TCP 方向结束时关闭连接，依赖发送端半关闭后继续收结果的应用可选择 Cuven WG。 [Hysteria 2 协议规范](https://v2.hysteria.network/docs/developers/Protocol/)

## 配置 Cuven WG

1. 在服务端配置 WireGuard，服务端设置 `ListenPort = 51820`，接口 MTU 设置为 `1280`（使用 `wg-quick` 时在 `[Interface]` 中填写 `MTU = 1280`）。为客户端生成独立的 WireGuard 密钥对，在服务端 Peer 中填入客户端公钥和客户端分配地址，例如 `AllowedIPs = 10.66.0.2/32, fd66::2/128`。为启用的 IP 家族配置服务端转发和出口路由。私有客户端地址应由服务端 NAT 至所选公网出口。使用原生路由 IPv6 时，确保地址属于 VPN 分配的前缀。通过防火墙限制原始 WireGuard 端口至本机，并向客户端开放中继端口。
2. 生成封装密钥并启动中继。中继服务器和 iPhone 的系统时间误差需在 90 秒以内，请在服务器上启用 NTP 时间同步。

   ```sh
   cd core
   go build -o cuven-wg-relay ./cmd/cuven-wg-relay
   (umask 077 && ./cuven-wg-relay -generate-key > relay-keys)
   ./cuven-wg-relay -key-file relay-keys -listen :51821 -upstream 127.0.0.1:51820
   ```

3. 在 iOS 选择 Cuven WG，输入中继地址和端口、客户端隧道地址、服务端 WireGuard 公钥、客户端私钥和封装密钥。若服务端 Peer 配置了 WireGuard 预共享密钥，客户端使用相同值。可只配置一种 IP 家族，另一种家族的流量在隧道期间被丢弃。重连时需要能访问中继端口。

如需让 DNS 使用与应用相同的运营方出口，可在出口部署自建 HTTPS 递归解析器，并在 Cuven 填写其 URL 和公网地址。权威 DNS 通常看到递归解析器的地址。使用公共递归 DNS 时，这一地址可能与网站看到的 VPN 出口不同。

### 中继密钥与连接限制

`-key-file` 每行一个标准 Base64 的 32 字节密钥，`#` 开头的行为注释，最多 32 个。文件不得对属组或其他用户开放任何权限（例如 `0600`）。中继还读取 systemd 凭据 `$CREDENTIALS_DIRECTORY/cuven-relay-key`（格式相同，可用 `LoadCredential=cuven-relay-key:/etc/cuven/relay-keys` 提供）和环境变量 `CUVEN_RELAY_KEY`，几处来源的密钥合并使用。建议每台设备一个密钥：用 `./cuven-wg-relay -generate-key >> relay-keys` 追加，删除对应行并重启中继即可吊销。中继日志不记录密钥和客户端地址。勿把密钥写入仓库。

`-max-peers`（默认 64）限制并发会话，`-max-peers-per-ip`（默认 4）限制每个 IPv4 地址或 IPv6 /64 的会话和 HTTPS/3 连接数，多台设备共用一个出口地址时需调高。新会话在本机 WireGuard 回复前视为未确认，5 秒内未确认即被清除；会话数满时先清除最早的未确认会话。

原始 UDP 中继只用会话自己的密钥解开来自该会话地址的报文。来自其他地址的报文要逐个密钥试解密，新会话和探测还要占用防重放缓存，因此两者都按来源限速：每个 IPv4 地址或 IPv6 /64、每个 IPv4 /24 或 IPv6 /48 以及全体来源各有上限，单个来源用完额度不影响其他来源（速率随 `-max-peers-per-ip` 调整）。某个会话已转发过的 WireGuard 数据从其他地址重放时直接丢弃。WireGuard 已确认的会话，其健康探测使用单独的防重放缓存，每个会话每秒 1 个（可突发 4 个），所以大量重放或新连接不会让已连接的设备探测失败。来源很多的洪泛仍可在持续期间耗尽全体额度，使新设备暂时连不上。

### HTTPS/3 载体与伪装站点

高安全模式或智能模式下，Cuven WG 可开启「HTTPS/3 载体」：客户端通过校验证书的 TLS 1.3 和 HTTP/3 CONNECT-UDP 承载 v3 报文。客户端配置中继公网 IP、端口和证书域名。

```sh
./cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -key-file relay-keys \
  -tls-cert /path/to/fullchain.pem -tls-key /path/to/privkey.pem -decoy-url https://www.example.com
```

每个封装密钥对应一个由密钥派生的 CONNECT-UDP 路径。路径或认证不符的请求和其他所有请求都交给伪装站点：`-decoy-url` 反向代理到指定的 http 或 https 源站，`-decoy-dir` 提供静态文件目录（不列出目录），两者都不设时一律返回空 404。`-tcp-decoy` 随 `-https3` 默认开启，在 `-listen` 的同一地址和端口上以 TCP TLS 提供同一伪装站点，并用 `Alt-Svc` 宣告 HTTP/3，因此需同时开放该端口的 UDP 和 TCP。未在 5 秒内完成认证的 QUIC 连接被关闭，握手空闲 3 秒即放弃。连接总数不超过 `-max-peers` 加 32，同一 IPv4 /24 或 IPv6 /48 的未认证连接不超过每 IP 上限的 4 倍；通过地址验证的新连接遇到这些上限时，会取代已服务至少 1 秒、仍未认证的最早连接。负载较高或单个地址达到上限时，要求 QUIC 地址验证（Retry）。 [HTTP CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298)

### 旧版封装

新客户端只使用 v3，v3 中继也不接受旧客户端，因此客户端与中继需一起升级。尚未升级的旧客户端需要以 `-envelope-version 1` 或 `-envelope-version 2` 启动的原始 UDP 中继，中继启动时记录警告：v1 带明文标记，两者都没有时间戳，防重放较弱。过渡期可在另一端口另起一个旧版本中继。HTTPS/3 只支持 v3。

### Cuven v3 封装

每个 UDP 报文是 24 字节随机 nonce 加 XChaCha20-Poly1305 密文，两个方向的密钥由 HKDF-SHA256 从封装密钥分别派生。报文类型、Unix 时间戳、长度和随机填充都在密文内，线上没有明文标记或版本号。接收方拒绝时间戳与本机时钟相差超过 90 秒的报文。中继另用按时间分代的 nonce 缓存拒绝重放的探测和新会话报文，每个 nonce 至少保留 182 秒（时间戳只精确到秒，报文最长约 181 秒内仍算新鲜），服务器墙上时钟回拨时最多再多保留 180 秒；探测应答的大小独立选择。

固定开销 47 字节，WireGuard 报文最长 1405 字节，UDP 负载不超过 1452 字节。默认填充把报文补到 96、128、192、256、384、512、768、1024、1232、1360、1452 字节中够用的最小一档，并以 1/4 的概率取更大一档。低路径 MTU 的网络可能需要使用 HY2。

中继只有在认证外层报文后才会转发到本机 WireGuard。客户端先确认中继可达，再等待 WireGuard 完成对端认证；之后每隔 15 到 35 秒（随机）探测一次中继，WireGuard 握手超过 200 秒未更新即重连，时长取单调时钟和墙上时钟中较大者，因此 iPhone 休眠期间也计入。客户端作为当前密钥的响应方且恰好丢失一个保活包时，正常的握手间隔可能略超过 200 秒，这时会多一次重连。标准 WireGuard 客户端需要连接原生 WireGuard 端口。 [WireGuard 协议](https://www.wireguard.com/protocol/)

## 仍可被观察的信息

- 接入网络能看到服务器 IP 和端口、连接时间、流量时序、包数和总量。填充只隐藏单个报文的确切长度。
- HY2 和 HTTPS/3 载体的 QUIC/TLS 握手特征来自 quic-go。Cuven WG 的 WireGuard 保活和 HTTPS/3 载体的 QUIC 保活间隔固定为 25 秒。访问 HTTP/3 伪装站点的普通浏览器会在 5 秒后被断开。
- 目标网站看到 VPN 出口 IP，并可结合 IP 归属及浏览器信号识别访问。HTTPS DNS 解析器（默认 Cloudflare）能看到查询内容。

## 依赖与供应链

Cuven 自行实现了 HY2 客户端协议、Cuven v3 封装和中继（重放缓存、准入控制、伪装站点）、隧道流管理和包过滤、入站状态过滤、整形模型及训练工具，以及 iOS 应用。密码学原语、TLS、QUIC、TCP/IP 栈和 WireGuard 使用经过广泛审计的现有实现：Go 标准库、golang.org/x/crypto、quic-go、wireguard-go 和 gVisor，没有自行重写。

`core/vendor` 保存全部第三方 Go 模块的源码，版本由 `go.mod` 和 `go.sum` 固定。安装 `go.mod` 声明的 Go 工具链后，构建和测试默认只读取 `core/vendor`，不需要联网。升级依赖时运行 `go get 模块@版本`、`go mod tidy` 和 `go mod vendor`，并审阅 `vendor` 的差异。`scripts/build-core.sh` 用 vendor 中的源码构建 gomobile；gomobile bind 不能在 vendor 模式下运行，因此改从模块缓存读取相同版本，先用 `go mod verify` 按 `go.sum` 校验，并以 `-mod=readonly` 禁止改写 `go.mod` 和 `go.sum`。

GitHub Actions 运行 `go mod verify`、vendor 一致性检查（重新生成 `core/vendor` 后不得有任何差异）、`go test -race`、`go vet`、两个命令行工具的构建和固定为 v1.10.0 的 `govulncheck`，并构建设备目标、运行 iOS 模拟器测试，最后把设备目标打包成未签名 IPA 上传为构件（见“标识符与重签”）。Actions 按提交哈希固定，令牌只有读取权限，互操作测试使用的官方 Hysteria 二进制按版本和 SHA-256 校验。

## 测试

```sh
cd core
go test -race ./...
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

若通过 `CUVEN_HYSTERIA_BIN` 提供官方 Hysteria 2 二进制文件，Go 测试还会拉起回环地址上的官方服务端验证互操作。

签名、系统 VPN 权限、Wi-Fi 和蜂窝切换、后台重连及应用兼容性需要在 iPhone 上验证。核心回环测试的握手时间无法代表公网首连或移动网络吞吐。

WireGuard® 是 Jason A. Donenfeld 的注册商标。
