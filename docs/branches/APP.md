# The app branch: the iOS app's redesign

The owner's brief (SGT 12/9). Read it before changing anything under ios/.

## What the app must be

- For everyone. A person who has never used a VPN app sets it up and uses it without help.
- Simple and well made. Fewer pages, fewer buttons, fewer settings to touch by hand. What most people never change is folded
  away, not shown on the first screens.
- The current visual style stays: colors, type, components, icons. The layout changes.
- Every word a customer reads is short and plain: no protocol names where a plain word works, no jargon, no long explanations
  on the main screens. Details go behind a single "?" or a folded section.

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
