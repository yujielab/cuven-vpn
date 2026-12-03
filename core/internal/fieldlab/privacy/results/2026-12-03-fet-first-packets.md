# FET first packets, Linux lab, 2026-12-03

2026-12-03-fet-first-packets.jsonl is privacy.TestFirstPackets at commit 6b4bbc3, with this commit's capture fix: one tcpdump per client session, --immediate-mode. It holds the first client payload to the server, as hex, of 12 fresh client sessions per variant. Keys: protocol, mode, transport, payload. The binaries are the same builds (SHA-256) as in 2026-12-03-linux.md. Lab keys and test certificates are made fresh each run, and the SNI is www.fieldlab.test.

| protocol | mode | transport | n | first-payload sizes (B) |
|---|---|---|---|---|
| hysteria2 | brutal | udp | 12 | 1250 |
| hysteria2 | bbr | udp | 12 | 1250 |
| tuic-v5 | bbr | udp | 12 | 1280 |
| vless-reality | vision | tcp | 12 | 1727–1823 |
| trojan | default | tcp | 12 | 1527 |
| shadowsocks-2022 | 2022-blake3-aes-128-gcm | tcp | 12 | 288–913 |
| amneziawg | junk | udp | 12 | 41–68 (a junk packet: Jc junk packets of Jmin–Jmax bytes precede the handshake) |
| amneziawg | no-junk | udp | 12 | 200 (the handshake initiation with S1 padding) |
| wireguard | default | udp | 12 | 148 |

NaiveProxy: 未测（实验环境无法获取 NaiveProxy 客户端）.
