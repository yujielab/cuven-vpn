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
