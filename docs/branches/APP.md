# The app branch: the iOS app's redesign

The owner's brief (SGT 12/9). Read it before changing anything under ios/.

## What the app must be

The owner's brief (SGT 12/15 ~20:30), word for word:

> 「app 重新设计，app仅一个界面，从上至下依次为(协议切换Rome/Solomon，安全性滑块，速度滑块，隐私保护滑块，智能模式开关，其它项目)，这样让任何人都可以上手和设置，所有的东西都高度自动化」

It supersedes the page layout below. The copy rules and the visual style (colors, type, components, icons) still hold.

- **One screen, no tab bar and no pushed pages.** From the top: the connect control and its status; 协议
  (Cuven Solomon | Cuven Rome, segmented, shown when the server has both); 安全性; 速度; 隐私保护; 「智能模式」;
  「其它」. 「其它」 holds servers (scan, delete), 例外网络, 通知, 隐私说明, 关于, 诊断 and 「高级」, as folded rows
  that open in place. A sheet only where the system needs one (the camera, the share sheet).
- **For everyone.** A person who has never used a VPN app sets it up without help. Everything is automatic by
  default; what most people never change stays folded.
- **Three named stops per slider**, each with one plain line (≤20 characters) for the selected stop. The stops
  write settings that already exist; the app adds no protocol behaviour. A stop the server cannot reach is not
  offered, and one short line says why. The app never silently changes a setting the user chose: a stored value
  between stops shows as the nearest stop and is written only when the user moves that slider.
- **「智能模式」** (on by default for new installs): the app chooses for the current network. Cuven Solomon uses
  its 智能模式; Cuven Rome keeps its own defaults, whose built-in choices adapt. While it is on, the sliders
  show what the app picked, are disabled, and say 「智能模式在自动调整」. Turning it off keeps those values.
  Existing users keep their settings, shown on the nearest stops.

### The mapping (ScreenControls.swift, tested in ScreenControlsTests)

| Slider | Stop | Writes (each protocol's own block) | Line under it |
|---|---|---|---|
| 安全性 | 基本 | 模式 标准; 阻止局域网 off (tunnel-wide) | 可用打印机等局域网设备 |
| 安全性 | 加强 | 模式 标准; 阻止局域网 on | 不能访问局域网设备，更安全 |
| 安全性 | 最高 | 模式 高安全 (blocks the LAN itself; 阻止局域网 unchanged) | 设置最严格，连接稍慢 |
| 速度 | 稳定 | 传输方式 优先 TCP | 优先走 TCP，适合限速的网络 |
| 速度 | 自动 | 传输方式 自动 | 自动选择更快的方式 |
| 速度 | 最快 | 传输方式 仅 HTTPS/3 | 始终走最快的通道 |
| 隐私保护 | 基本 | 混淆强度 关; 追踪器拦截 off | 不加掩护流量，最省流量 |
| 隐私保护 | 平衡 | 混淆强度 平衡; 追踪器拦截 on | 少量掩护流量，拦截追踪器 |
| 隐私保护 | 强 | 混淆强度 强; 追踪器拦截 on | 更多掩护流量，通话会变慢 |
| 智能模式 on | Solomon | 模式 智能 (sliders show 加强 · the stored 速度 · the stored 隐私保护) | 智能模式在自动调整 |
| 智能模式 on | Rome | Rome's defaults: 标准, 混淆强度 平衡, 传输方式 自动 | 智能模式在自动调整 |
| 智能模式 off | Solomon | 模式 标准, 阻止局域网 on (what 加强 showed); 速度 and 隐私保护 unchanged | |
| 智能模式 off | Rome | unchanged | |

Cuven Rome uses the same table on its own block (Rome has no 智能 mode; 速度 applies only to a link with both
carriers). Reading stored settings: 智能 → 加强 with the switch on; 高安全 → 最高; 标准 → 加强 or 基本 by 阻止局域网;
传输方式 and 混淆强度 by their value. Limits: a code that allows no 高安全 (Solomon with a host name) reaches 基本–加强
(「这台服务器的二维码最高到「加强」」); a server with one carrier keeps 速度 at 自动 (「这台服务器只有一种通道」); a code
that allows no 智能 disables the switch (「这台服务器的二维码不支持智能模式」). TCP 加速 has no switch of its own: it is on
in 模式 标准 (基本 and 加强) and off in 高安全 and 智能, as before.

Everything else stays reachable under 「其它 › 高级」 (folded): 始终开启, 自动连接, DNS, 防止应用绕过 VPN and
追踪器拦截 on its own.

## What changes

- Remove features most people don't need, the speed test first.
- Rebuild the monitoring page. It jitters today and isn't useful. It shows a few stable numbers a customer cares about, without
  layout shifts or constant animation.
- Merge the three on-device neural networks into one model, **Cuven Sulfur**, that keeps each one's function and each one's
  safety limits and tests.
- Rome and Solomon are still being improved on their branches. Protocol-specific screens and defaults get targeted
  adjustments once they are ready; until then, keep each protocol's behaviour as it is.

## How work lands

- Branches merge into `app`. A push to `app` runs CI, the iOS build and tests included; that is the only place Swift compiles.
- `app` merges into `main` when its CI is green, then `main` into `rome` and `solomon`, as for the protocol branches.
- Core changes (Cuven Sulfur, removing the speed test's plumbing) follow the shared-code rules in CLAUDE.md.

## Copy rules

For every word a customer reads in the app. Go strings that reach the screen follow them too.

- **Short.** A title is a few words. A row has at most one line of help under it, about 20 characters. A banner or
  confirmation is one or two short sentences. Anything longer goes behind one ⓘ or into a folded section, never on the
  first screens.
- **Plain.** Say what happens to the person, not how it works: 「断线时不会漏出流量」, not 「fail-closed，保留路由并
  阻断」. No protocol, crypto or OS-internal words on 主屏幕, in the first sections of 设置 or in alerts: no TLS,
  QUIC, HTTP/3, WireGuard, 0-RTT, DoH, on-demand or kill switch. Product names (Cuven Solomon, Cuven Rome) appear only
  where the choice is made (协议) and in 诊断.
- **One idea per sentence.** Lead with the outcome or the action. Drop the reasons nobody asked for.
- **Name things one way.** The same words in the button, the row, the confirmation and the help: 删除服务器,
  扫描二维码, 始终开启, 智能模式, 连接详情. Point to places by what they're called: 「设置 › 高级」.
- **Tell people what to do.** An error or a locked row says what to do next (「先断开连接」), not only what went wrong.
- **Be calm and honest.** No exclamation marks and no alarm words. Never claim more protection than the app gives;
  when a detail matters for safety, it goes behind ⓘ, it isn't dropped.
- **Chinese punctuation and spacing.** Full-width punctuation in Chinese text, 「」 for names of controls, a space
  between Chinese and Latin letters or digits (「2 台」, 「iOS 设置」).
- **Owner tools are exempt.** 开发者, 实验性功能, 对比测试 and the details pages under 诊断 may stay technical.
