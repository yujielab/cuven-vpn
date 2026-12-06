# DESIGN18 §2.3 leak and fail-closed rows, Linux lab, 2026-12-06

**这些行只比较 Linux 命令行守护进程；不能作为任何应用对应用 fail-closed 比较的证据（iOS/Android 客户端，包括对手的，依赖系统的 VPN 断网保护）。** Cuven Solomon has no row here. Its fail-closed behaviour belongs to iOS (the Network Extension's includeAllNetworks and on-demand rules), so it waits for a device row. No Solomon-vs-rivals fail-closed claim rests on this table.

Method: privacy.TestLeaks at commit 00152ed. Each client runs in its documented full-device mode:
- WireGuard and AmneziaWG: wg-quick's fwmark routing.
- TUIC, Trojan and SS-2022: sing-box TUN with auto_route, strict_route and DNS hijack.
- VLESS-REALITY: sing-box's VLESS-REALITY client (vision, uTLS chrome) behind the same TUN, against the Xray server.
- Hysteria 2: its TUN mode, with the server excluded.

Probes from the client namespace:
- An IPv4 request to a lab site at 198.18.0.80/whoami. The site reports the source address, and 「泄漏」 means it saw the client's own link address.
- A name lookup through the system resolver at 198.18.0.53. 「泄漏」 means a DNS packet crossed the link in clear.
- An IPv6 request.

Both the site and the resolver sit off the link, in the server namespace, reached by the client's default route. Each phase is captured on the client's link.

The probes run in four phases:
1. 启动前: no client is running.
2. 隧道运行: the tunnel is up.
3. 隧道断开、客户端仍在运行: nftables on the client drops every packet to the server, as a blocked path or an unreachable server would. This phase is the fail-closed result. Every client keeps its routes into its interface, so traffic is dropped (阻断), not leaked.
4. 客户端进程崩溃后: the client daemon is killed with SIGKILL. A userspace daemon owns its TUN. When it dies, the interface and the routes into it vanish, and traffic takes the main table's default route. That holds for every row here. Kernel WireGuard has no daemon to crash, so its interface and wg-quick's routes would stay (依据文档).

IPv6 is 未测: the session kernel boots with ipv6.disable=1, and the full-device configs leave IPv6 out (stated in Notes). Naive is 未测 because there is no client.

Run at commit 00152ed36402d6573f16f9da28a17c7d149b6129; executed binaries (SHA-256):

- amneziawg-go `512c0650a2e3fd66b4a451fb7906ed0fa00f8ed3a55068ab9189a1b95d5a7293`
- awg `69d1349275a1a97853478c75b62019fcd6707022f231c794e7f45b00e3d0f8e9`
- fieldlab-site `cb8c38428682510d1564ee6e6cf26b348189fde27540411bdb5d252cbc9ea2fe`
- hysteria `c7f819b5f4f0efdbfd96e4a271545d0d02443b061b72ab4a42bc70151d78c37e`
- privacy.test (the harness) `b46bce150fd01625119e6ab4d48833a96654613386867fed1f46bd484ad4cc7b`
- sing-box `9f9d60626e2d5f7edc0ad07c40744d3c9ab1d42cb52d5625fcd811ff5465210f`
- wg `db75235c853de9bb1c20df798ab86c9a3bc4bdf3fc66758e1aaed6f5e23973a8`
- wireguard `260a633a96cffcc4bd35c2c42473ce0c02401a3bce3fc2fbe8b8d8e4c7d5cb62`
- xray `07c0adc2a14c75f7a4fa13791bf457f503558b4b4624f8119d70028ba9f1e337`


| 协议 | 启动前 IPv4 / DNS | 隧道运行 IPv4 / DNS | 隧道断开、客户端仍在运行 IPv4 / DNS（fail-closed?） | 客户端进程崩溃后 IPv4 / DNS | IPv6 | 备注 |
|---|---|---|---|---|---|---|
| wireguard | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out；kernel WireGuard has no daemon to crash: its interface and wg-quick's routes would stay (依据文档) |
| amneziawg | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out；kernel WireGuard has no daemon to crash: its interface and wg-quick's routes would stay (依据文档) |
| hysteria2-brutal | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| hysteria2-bbr | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| tuic-v5 | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| vless-reality-vision | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| trojan | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| shadowsocks-2022 | 泄漏 / 泄漏 | 经隧道 / 无 | 阻断 / 无（是） | 泄漏 / 泄漏 | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| naive | — | — | — | — | — | 未测：实验环境无法获取 NaiveProxy 客户端 |
