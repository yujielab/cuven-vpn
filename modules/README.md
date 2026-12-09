# 模块

这个目录是 Cuven Solomon 可更新安全组件和神经网络的发布源：签名的索引和数据包。模块只含数据（模型权重、名单、参数），从不含代码。格式、边界和用例的完整定义见 `core/modules/doc.go`。

| 模块 | 标题 | 类型 | 内容 | 使用者 |
| --- | --- | --- | --- | --- |
| `shaper` | 神经网络流量整形模型 | model | `model.json`（`core/shaping/model/default.json`） | 隧道扩展 |
| `domain-risk` | 域名风险模型 | model | `model.bin` 和五个名单（`core/exempt/clean`） | 应用（采集清理） |
| `exemption-guard` | 例外网络防护名单 | ruleset | 七个拒绝名单（`core/exempt/names/data`） | 应用和隧道扩展 |
| `throttle` | 限速检测参数 | params | `params.json`（`core/wg` 的 `ThrottleParams`） | 隧道扩展 |
| `sulfur` | Cuven Sulfur | model | 两部分：names（`names-model.bin` 和五个名单）、throttle（`throttle-params.json`，可选 `throttle-rule.json`、`throttle-plan.json`、`throttle.cvnn`） | 各部分各自的位置 |

Cuven Sulfur 把域名风险模型和限速检测参数放进一个签名包：一个版本、一次更新。每部分保留自己的文件、上限、边界和用例；没有一部分是神经网络。内置 v1 没有自己的数据，只指向正在使用的 `domain-risk` 和 `throttle`，所以这里不发布 `sulfur-1`。启用 v2 及以后的版本后，它的两部分取代这两个模块；撤销或回落时原样恢复它们。用 `core/cmd/cuven-sulfur` 打包、查看和校验，然后照常用 `cuven-module index`、`sign`、`verify` 发布。详见 `docs/research/cuven-sulfur.md`。

应用内置的数据就是每个模块的 v1，始终编译在应用里；这里发布的 v1 与内置数据逐字节相同（`core/modules` 的测试会检查），所以检查更新时显示「已是最新」。证书固定、v3 信封加密、后量子加密、断开时阻止流量、始终阻止的地址、防止应用绕过 VPN、阻止局域网访问和掩护流量是固定组件，不能替换。

## 目录

- `index.json`：发布的全部版本，每项有 `id`、`version`、`title`、`kind`、`notes`、`file`、`size`、`sha256`、`minCore`、`cases`、`requiredCases`，以及整份索引的 `seq`、`issued` 和 `expires`。
- `index.json.sig`：对 `index.json` 原始字节的 Ed25519 分离签名和签名密钥的 key id。
- `packages/<id>-<version>.json`：数据包，含说明、数据文件（base64）和评测用例。
- `src/<id>/module.json`：打包的输入（说明、数据文件路径、用例）。`pack` 是确定性的，同样的输入总是得到同样的字节。

## 应用如何使用

- 只有用户在「诊断与安全 › 模型」点「检查更新」时，应用才从 `ModulesSourceDefault()`（现在是 `https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/`）下载 `index.json` 和 `index.json.sig`。没有后台或自动检查。改用 Cloudflare R2 时，只需修改 `core/modules/index.go` 里的常量 `SourceDefault`，并把这个目录原样上传。
- 应用拒绝：未知密钥签名的索引、签名不符的索引、过期的索引、`seq` 小于已接受值的索引（以及 `seq` 相同但内容不同的索引）、超过 256 KB 的索引和超过 8 MB 的数据包。数据包的大小和 SHA-256 必须与签名索引中的条目一致。
- 「下载并评测」先校验数据包和它的边界，再与正在使用的版本对比：应用内置的不变用例、候选版本的用例和正在使用的版本的用例一起运行。候选版本没有通过任何一个必需用例时不能启用。
- 启用后，应用立即使用新的域名风险模型和防护名单；隧道扩展在下次连接时使用，应用把已启用模块的签名索引和数据包写入钥匙串，扩展连接前重新校验签名、校验和、边界和必需用例。钥匙串中的数据被改动，最多只会让模块回落到内置版本。
- 「恢复内置版本」回到上一个启用的版本或内置版本。已启用的版本在下次启动时校验失败，会回落到内置版本并在页面上说明原因。
- 保存在应用的 Application Support/Modules（不进入备份）：最近接受的索引、下载的数据包、状态和更新记录（模块、版本和时间，最多 200 条）。不保存任何网站、地址或流量内容。

## 边界（不会比内置更弱）

- `shaper`：能在 `core/shaping` 中加载；在固定的合成流量上，每个报文的大小都在信封范围内，同一种子的结果一致。用例评测的是不带下限的网络本身（`Simulator.TargetSize`）；隧道中网络只在默认桶填充选出的大小之上加大（填充下限，对每个模型版本都一样），所以实际填充比用例中的多。
- `domain-risk`：模型和名单格式正确，能加载；必需用例通过。
- `exemption-guard`：每个名单都必须包含内置名单的全部条目。更新只能增加条目，不能删除。
- `throttle`：可疑丢包率 1–10%，评估窗口 5–30 秒，两次调整的间隔 30–600 秒，TCP 对比时长 10–60 秒，TCP 需要快 1.2–3.0 倍，结论有效期 1–30 分钟，结论最长有效期 10 分钟–12 小时（不短于结论有效期），最少包数 100–5000，排队延迟阈值 50–500 毫秒。

应用内置的不变用例同样适用于每个新版本：常见网站不标风险、随机生成的域名被标出；公共 DoH、STUN 和地址回显服务永远不能例外；干净的路径不判为可疑、3% 丢包判为可疑、只有排队延迟时不换端口；整形模型不越界、结果一致、没有数值故障、额外流量不超过 50% 并且确实在填充。

## 发布新版本

在 `core/` 目录运行（`go run ./cmd/cuven-module` 也可以换成先 `go build` 出的程序）：

1. 准备新数据，例如重新训练的 `model.json` 或增加了条目的名单，并新建或修改 `../modules/src/<id>/module.json`：`version` 加一，更新 `notes` 和文件路径，补充评测用例（用例格式见 `core/modules/doc.go`）。
2. 打包：

       go run ./cmd/cuven-module pack -manifest ../modules/src/<id>/module.json -out ../modules/packages/<id>-<version>.json

   `pack` 会检查边界和必需用例，越界时拒绝。保留 `packages/` 里各模块的 v1，旧的更高版本可以删除。
3. 生成索引，`seq` 必须比上一次发布的大（现在是 1）：

       go run ./cmd/cuven-module index -packages ../modules/packages -seq <上次加一> -days 365 -out ../modules/index.json

   索引过期后应用不再接受它，但已经启用的模块继续有效。到期前重新生成并签名即可（`seq` 同样加一）。
4. 用离线保存的私钥签名，然后校验：

       go run ./cmd/cuven-module sign -key <私钥文件> -index ../modules/index.json
       go run ./cmd/cuven-module verify -dir ../modules

5. 提交到 `main`（或上传到 R2）。合并到 `main` 之前，GitHub 上的路径返回 404，应用显示「模块源暂不可用」，这是正常的。

## 密钥

- 现在信任的密钥是 `core/modules/trust.go` 中的引导密钥，key id `6b9d4cb2d0b9e093`。私钥由所有者离线保存，从不进入仓库。
- `go run ./cmd/cuven-module keygen -out <目录>` 生成新密钥：私钥文件权限 0600，不会覆盖已有文件；命令打印公钥和 key id。`sign` 拒绝其他用户可读的私钥文件。
- 轮换：
  1. 用 `keygen` 生成新密钥，把新公钥和 key id 加入 `trust.go` 的 `pinnedKeys`（保留旧密钥），发布应用；
  2. 大多数用户更新后，用新私钥签名下一份索引（`seq` 加一）；
  3. 在之后的版本中从 `pinnedKeys` 删除旧密钥，并销毁旧私钥。
- 私钥泄露时，持有者能签出新的索引，但每个版本仍须通过边界和必需用例：防护名单只能增加、参数不出范围、整形模型不越界。应尽快发布只信任新密钥的应用版本。
