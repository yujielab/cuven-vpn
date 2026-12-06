# DESIGN18 §2.3 leak and fail-closed rows, Linux lab, 2026-12-03

Method: privacy.TestLeaks. Each client runs in its documented full-device mode:
- WireGuard and AmneziaWG: wg-quick's fwmark routing.
- TUIC, Trojan and SS-2022: sing-box TUN with auto_route, strict_route and DNS hijack.
- Hysteria 2: its TUN mode, with the server excluded.

Three probes run from the client namespace:
- an IPv4 request to a lab site, 198.18.0.80/whoami. The site reports the source address; "泄漏" means it saw the client's own link address.
- a name lookup through the system resolver, 198.18.0.53. "泄漏" means a DNS packet crossed the client's link in clear.
- an IPv6 request.

The site and the resolver both sit off the link, in the server namespace, reached by the client's default route. Each probe runs at three moments: before the client starts, with the tunnel up, and 1 s after the client daemon is killed with SIGKILL (a crash, so no clean-up runs). Each probe is captured on the client's link.

IPv6 is 未测: the session kernel boots with ipv6.disable=1. VLESS-REALITY has no full-device mode in these configs, and Naive has no client, so both are 依据文档 or 未测.

Cuven Solomon has no row here. Its fail-closed behaviour belongs to iOS (the Network Extension's includeAllNetworks and on-demand rules), so it is a device row. The engine has no Linux full-device mode.

Run at commit d36ce802e8740c84876e4b6b7afc8a18f1fd8d5f; executed binaries (SHA-256):

- amneziawg-go `512c0650a2e3fd66b4a451fb7906ed0fa00f8ed3a55068ab9189a1b95d5a7293`
- awg `69d1349275a1a97853478c75b62019fcd6707022f231c794e7f45b00e3d0f8e9`
- fieldlab-site `e77d93ac8d1d3857022532b61ead7990d5d14ac451322613fd394dd5a3d6935a`
- hysteria `c7f819b5f4f0efdbfd96e4a271545d0d02443b061b72ab4a42bc70151d78c37e`
- sing-box `9f9d60626e2d5f7edc0ad07c40744d3c9ab1d42cb52d5625fcd811ff5465210f`
- wireguard `260a633a96cffcc4bd35c2c42473ce0c02401a3bce3fc2fbe8b8d8e4c7d5cb62`
- xray `07c0adc2a14c75f7a4fa13791bf457f503558b4b4624f8119d70028ba9f1e337`


| 协议 | 启动前 IPv4 / DNS | 隧道运行 IPv4 / DNS | 客户端被杀后 IPv4 / DNS（fail-closed?） | IPv6 | 备注 |
|---|---|---|---|---|---|
| wireguard | 泄漏 / 泄漏 | 经隧道 / 无 | 泄漏 / 泄漏（否） | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out；「被杀」kills the userspace daemon, whose interface goes with it; kernel WireGuard has no daemon to crash, and its interface and wg-quick's routes would stay (traffic stopped, not leaked): 依据文档 |
| amneziawg | 泄漏 / 泄漏 | 经隧道 / 无 | 泄漏 / 泄漏（否） | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out；「被杀」kills the userspace daemon, whose interface goes with it; kernel WireGuard has no daemon to crash, and its interface and wg-quick's routes would stay (traffic stopped, not leaked): 依据文档 |
| hysteria2-brutal | 泄漏 / 泄漏 | 经隧道 / 无 | 泄漏 / 泄漏（否） | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| hysteria2-bbr | 泄漏 / 泄漏 | 经隧道 / 无 | 泄漏 / 泄漏（否） | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| tuic-v5 | 泄漏 / 泄漏 | 经隧道 / 无 | 泄漏 / 泄漏（否） | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| vless-reality-vision | — | — | — | — | no full-device mode in the lab build (Xray's TUN is not in the configs): 依据文档 |
| trojan | 泄漏 / 泄漏 | 经隧道 / 无 | 泄漏 / 泄漏（否） | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| shadowsocks-2022 | 泄漏 / 泄漏 | 经隧道 / 无 | 泄漏 / 泄漏（否） | 未测 | IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out |
| naive | — | — | — | — | 未测：实验环境无法获取 NaiveProxy 客户端 |
