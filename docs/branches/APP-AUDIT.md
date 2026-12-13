# App audit against APP.md (SGT 12/13)

Base: `app-next` (origin/app plus origin/main). File:line refers to that base. "Fixed" means it is fixed on app-next.
Owner tools (诊断 and its details pages) and 协议说明 are exempt from the copy rules and not listed.

## First run, as someone who has never used a VPN
Empty state → 扫描二维码 → device registration → 保存并连接 → the iOS prompt → connected.

1. ios/App/Screens/Home/HomeView.swift:38. Before the first scan, the toolbar shows a second 「扫描二维码」 next to the card's
   prominent one. Two buttons for one action. **Fixed:** the toolbar button shows only once a server exists.
2. ios/App/Screens/Home/HomeView.swift:77. The empty-state footnote has three sentences. **Fixed:** two sentences;
   choosing from 照片 is already a button on the scanner.
3. ios/App/Screens/Home/ConnectControl.swift:89. The first 「保存并连接」 opens iOS's "add VPN configuration" prompt
   without warning. A first-time user may refuse it. **Fixed:** one line under the button before the first save.
4. ios/App/DeviceRegistrationOverlay.swift:47. 「…私钥不会离开本机。」 is jargon on the first screen after a scan.
   **Fixed:** 「密钥只留在这台设备上。」
5. ios/App/DeviceRegistration.swift:188,192,195. Registration errors run to three clauses. **Fixed:** at most two short
   sentences, each ending with what to do.

## 主屏幕 and alerts
6. ios/App/VPNController+Presentation.swift:114. With 始终开启 saved, the pill says 「按需连接」 (on-demand). The setting is called
   始终开启. **Fixed.**
7. ios/App/VPNController+Presentation.swift:84. Both branches of the ternary are the same string. **Fixed** (dead code).
8. ios/App/Screens/Home/ConnectionCard.swift:313. The 始终开启已暂停 strip has three sentences. **Fixed:** two.
9. ios/Tunnel/PacketTunnelProvider.swift:1762-1771 and ios/Shared/LastStopRecord.swift:58-63. The reasons 主屏幕 shows after
   a failed connect use 隧道核心, 路由, 凭据, 服务端配置 and keychain-access-groups, and most don't say what to do.
   **Fixed:** one plain list (`LastStopRecord.plainFailureText`) used by both; 诊断 keeps the technical text.
10. ios/Shared/NotificationPreferences.swift:323-355. The notification bodies say 「被拦截，不会绕过加密连接发出」 while
    主屏幕 says 「流量暂停，不会漏出」. **Fixed:** the same words, at most two sentences.

## Name things one way
11. ios/App/Screens/Home/MonitorPage.swift:15,29. The link says 「连接详情」 but the page it opens is titled 「监控」.
    诊断 and 隐私说明 also point to 「监控」 (DiagnosticsDocument.swift:493,727; ExtensionResources.swift:41,54,58;
    PrivacyView.swift:27; StorageManifest.swift:124). **Fixed:** 连接详情 everywhere.
12. ios/App/VPNController.swift:2113. The notice points to 「设置 › 高级」 and 「阻止局域网访问」. Neither exists any more;
    the row is 「允许访问局域网设备」 under 设置. **Fixed.**
13. ios/App/Screens/Settings/NotificationSettingsView.swift:123,127,147 and VPNController.swift:1387 say 「系统设置」,
    while the scanner says 「iOS 设置」. **Fixed:** 「iOS 设置」.
14. The notification titles and the rows under 设置 › 通知 name the same event differently: 已改用/已换用备用通道,
    连接已恢复/已恢复连接, 局域网流量可能未受保护/部分流量可能不走 VPN (NotificationPreferences.swift:336,382,387;
    NotificationSettingsView.swift:41,45,48). **Fixed:** the notification's title is used for both (notices never say VPN).

## 设置, first section
15. ios/App/Screens/Settings/SettingsView.swift:213. The paused-state help under 自动连接 has two sentences, more than one
    line. **Fixed:** 「已暂停，重新连接即可恢复」.

## 例外网络 and the protocol pages
16. ios/App/Screens/Settings/ExemptionsView.swift:36,195. The page body holds five 须知 paragraphs, and the idle capture text
    has three sentences. **Fixed:** 须知 goes behind the switch's ⓘ, and the switch's help says 「例外网站能看到你的真实 IP」.
17. ExemptionRulesView.swift:201,203 and RuleEditorSheet.swift:173-176 say 「隧道扩展」. **Fixed:** plain words.
18. ios/App/Screens/Settings/ProtocolSettingsView.swift:87. The 模式 row's help is the full mode line (up to 40 characters).
    **Fixed:** a short line (≤20, tested). The full line stays on each choice in the menu.

## Checked and left as is
- 设置 has one 连接 section: 协议 (2-in-1 servers only), each protocol's page, 始终开启, 允许访问局域网设备; the rest only when changed.
- 连接详情 folds 线路, 加密 and protections into 「详细信息」. The 协议 menu may name products; 协议说明 is a details page.
- Go strings: experiment titles (core/mobile/experimental_*.go) no longer reach the app; module titles only in 诊断 › 模型;
  rome/link.go errors are replaced by the app's own text (VPNProfile.swift:703).
