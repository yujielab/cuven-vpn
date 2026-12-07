# README changes for the Hysteria 2 removal (app branch claude/r16-app-nohy2)

The client keeps Cuven Solomon only until Cuven Rome joins (owner decision). PrivacyView has no Hysteria 2
sentence. README lines as of dev 1a121706; "drop" removes the sentence or paragraph, "→" gives the replacement.
Lines that describe core or server internals (762, 769, 782, 806) follow hs's core removal.

| Line | What | Action |
|---|---|---|
| 9 | Protocol table row 「Hysteria 2 …」 | drop the row (Rome's row comes with Rome) |
| 12 | 「两种协议各保存一份配置…添加备用服务器…协议…自动」 | → 「「扫描二维码」设置服务器。客户端目前只支持 Cuven Solomon（Cuven Rome 即将加入）；Hysteria 2 已不再支持，早期版本保存的 Hysteria 2 配置会在更新后删除并提示。」 |
| 16 | 「私钥、预共享密钥、封装密钥和 HY2 凭据只来自二维码…」 | drop 「和 HY2 凭据」 |
| 24 | 主屏幕 server list: 主/备用服务器 | drop the 备用服务器 part: the list shows the one saved server |
| 82 | 安全组件 table mentions per protocol | drop any Hysteria 2 column/row mention |
| 156 | 「…不含 HY2 服务端」 | drop the clause |
| 304 | 「…和 `hysteria2://`、`hy2://` 链接（见「配置 Hysteria 2」）」 | → 「支持 `CUVEN1:` 二维码（Cuven Solomon，总是使用 HTTPS/3 载体，格式见下）。`hysteria2://`、`hy2://` 链接提示「Hysteria 2 已不再支持，请扫描 Cuven Solomon 或 Cuven Rome 的二维码」。」 |
| 306 | 「添加备用服务器」/「添加另一种协议」 | drop the bullet |
| 345 | reconnect paragraph if it mentions switching protocols | drop 「智能模式…切换到另一种协议」 if present |
| 354 | 「HY2 换用新套接字时…」 | drop the bullet |
| 356 | 「…HY2 仍按距上次收到服务器数据的时间判断。」 | drop that sentence |
| 366 | fail-closed start: 「…或备用配置…」 if present | drop the fallback part |
| 367 | 「…扫描主服务器和备用服务器的二维码」 | → 「…扫描服务器的二维码」 |
| 369 | (check) any 备用 mention | drop it |
| 425 | 「…服务器写成域名的 HY2 链接不能使用高安全模式和智能模式。」 | drop that clause |
| 433 | 「HY2 只接受 TLS 1.3 的 X25519MLKEM768…」 (智能模式 list) | drop the bullet; smart mode's list no longer names 后量子加密 |
| 441 | 「HY2 和 Cuven Solomon 的 HTTPS 载体…可由二维码携带证书指纹」 | → 「Cuven Solomon 的 HTTPS 载体（HTTP/3 和 TCP 备用通道）可由二维码携带证书指纹…」 |
| 450 | `pinSHA256` in HY2 links | drop the paragraph |
| 454 | 实验性功能 intro if it names Hysteria 2 | drop the mention |
| 501 | 「Hysteria 2 只随机化保活…」 (流量混淆) | drop the bullet |
| 511 | 「HY2 只有保活随机化…」 | drop the bullet |
| 523 | 传输方式: 「Hysteria 2 和早期版本保存的原始 UDP 配置不使用它」 | → 「早期版本保存的原始 UDP 配置不使用它」 |
| 587 | 诊断 「服务器名称（Hysteria 2 和 HTTPS/3 配置：…）」 | → 「服务器名称（HTTPS/3 配置：…）」 |
| 593 | (check) 扩展资源 if it names HY2 | drop it |
| 607–611 | section 「配置 Hysteria 2」 incl. 连接前先确认目标 for HY2 | drop the section; 连接前先确认目标 now says 「例外网络的直连中…」 only (core/mobile/experimental_dialfirst.go) |
| 762 | packet sizes if HY2 is named | hs's call |
| 769 | 「HY2 和 HTTPS/3 载体的 QUIC/TLS 握手特征…」 | → 「HTTPS/3 载体的 QUIC/TLS 握手特征…」 (after hs) |
| 782 | 「自行实现了 HY2 客户端协议…」 | drop 「HY2 客户端协议、」 (after hs) |
| 806 | `CUVEN_HYSTERIA_BIN` interop test | drop with hs's core removal |

New lines:
- 智能模式 (wherever it is described): 「智能模式只使用 Cuven Solomon，不在协议之间切换。」
- 本机保存 / StorageManifest's 「传输方式记录」 now reads 「早期版本智能模式记录的两种协议的成功和失败次数，不含地址或时间；此版本不再记录，扩展启动时删除」.

## Cuven Rome (app side, claude/r16-app-nohy2 c0d65d83)

The lead applies these lines when the Rome batch lands. They describe what the app does, not how fast it is
(ROME-CLIENT §9).

PrivacyView (the line above, after the Solomon ticket sentence):
- 「Cuven Rome 的会话恢复数据（最多两张恢复票据、TLS 会话状态和服务器设置）同样在钥匙串中另存一份：只存于本机、不同步，以二维码中的密钥加密、只对应当前链接，高安全模式不保存，「删除配置和密钥」时删除。」
- After the 统计中转 list, Rome adds only counters: 「Cuven Rome 的当前通道、是否使用 0-RTT、会话恢复次数，以及重连时保留和重置的连接数」. No addresses.

README:
| place | line | action |
|---|---|---|
| scan / 添加服务器 | 「支持 CUVEN1 二维码和 hysteria2:// 链接」 | → 「支持 Cuven Solomon（CUVEN1）和 Cuven Rome（ROME1）二维码」 (the app's own hint now says so) |
| 123 | after 「…Cuven Solomon 的 TLS 会话票据另在钥匙串中保存一份…」 | add the PrivacyView Rome sentence above |
| 772 | session tickets | add 「Cuven Rome 的恢复票据同样保存在本机钥匙串（以二维码中的密钥加密），扩展重启后可用于恢复会话。Cuven Rome 的 0-RTT 只在标准模式、服务器允许且持有票据时使用；0-RTT 发出的会话请求和每个连接最多 16 KiB 的首批数据不具备前向安全，且可能被重放。」 |
| 本机保存 | new row | 「Cuven Rome 恢复票据（钥匙串，dev.cuven.vpn.rome-tickets）」: as StorageManifest's row |
| 本机保存 | 连接凭据 | 「Cuven Solomon 的 WireGuard 私钥、预共享密钥和封装密钥，或 Cuven Rome 二维码的完整链接（含密钥和入口地址）」 |
| 协议 | new paragraph | 「Cuven Rome：经 HTTP/3（QUIC）或 TCP 443 上的 HTTP/2 传输；网络切换或重连后恢复会话，已有的 TCP 连接尽量保留。应用只知道入口数量、端口和服务器名称，入口地址只在钥匙串的链接和隧道核心中（入口一律是 IP 地址，从不查询域名）。可以使用高安全模式；第一版不支持智能模式。尚未经过实地测试。」 |
| 例外网络 | server set | 「Cuven Rome 的入口地址由隧道核心在解析链接后加入例外网络的服务器列表，应用本身不保存这些地址。」 (hs adds this inside StartRome) |
| iOS 设置 › VPN | server address | 「Cuven Rome 配置在系统设置中显示的服务器地址是占位的 rome.invalid，真实入口不出现在系统设置中。」 |
| 服务器名称 | Rome link name | 「Cuven Rome 二维码中的名称只保留 ASCII 字母、数字和 . _ -；其他名称不显示，服务器卡片显示「未命名服务器」。」 (v1; widening is a separate item once wire states ROME-v1's charset) |
| 传输方式 | applies to | 「Cuven Solomon 的 HTTPS/3 配置，以及同时含 HTTP/3 和 TCP 的 Cuven Rome 链接使用它」 |
| 监控 / 诊断 | new rows | 「Rome 通道、0-RTT、会话恢复、跨重连保留的连接、重连时重置的连接」 |
| 连接前先确认目标 | ⓘ | 「Cuven Rome 的连接和例外网络的直连中…」 (core/mobile/experimental_dialfirst.go) |

例外网络 and Rome (dns's review of H1): while a Rome profile runs, a rule covering the relay's own SNI (a parent domain too) is suspended in
the core (Bypass.RuleCount drops by one) and returns when the profile changes. The app does not show the core's
count: 例外规则 lists the saved rules, and nothing on the page reads RuleCount. So no copy changes there today. If a
count of rules in effect is ever shown, it must be labelled 「生效中的规则」 beside the saved count.
README, 例外网络 section, new sentence: 「使用 Cuven Rome 时，覆盖该服务器名称的例外规则（包括其上级域名的规则，例如服务器名称为 relay.example.com 时的 example.com）暂停生效；规则仍保留，更换配置后恢复，以免服务器自身的连接绕过 VPN。」

## One server, two protocols (final IPA)

README, 协议 section, replace the Rome paragraph's first sentence with:
「同一台服务器可以同时提供 Cuven Solomon 和 Cuven Rome：扫描服务器的二合一二维码（CUVEN1）后，可在「设置 › 协议」中随时切换。切换时不断开 VPN，新的连接立即使用新协议，进行中的连接在原协议上完成；切换失败时继续使用原协议。仍可单独扫描 Cuven Solomon 的二维码或 Cuven Rome 的 ROME1 链接。二合一服务器默认使用标准模式（智能模式不支持 Cuven Rome）。」
Re-sign mode: 「重签名模式下应用与隧道扩展之间的消息被拒收，协议切换在重新连接后生效。」
本机保存 › 连接凭据: 「Cuven Solomon 的 WireGuard 私钥、预共享密钥和封装密钥，和/或 Cuven Rome 的完整链接（含密钥和入口地址），保存在同一个钥匙串项中」.
