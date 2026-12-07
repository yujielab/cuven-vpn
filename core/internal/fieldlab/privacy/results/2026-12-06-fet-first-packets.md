# FET first packets, Linux lab, 2026-12-06

These are shield's FET input files. Each line has exactly the keys protocol, mode, transport and payload. The payload is the first client payload to the server, as hex, from one fresh client session. There is one capture per session (tcpdump --immediate-mode) and n = 12 sessions per variant. They were built and run at commit 00152ed, with the same rival binaries (SHA-256) as the 2026-12-06 privacy run (2026-12-06-linux.md, in git history at 68b5381; the rival binaries are unchanged in 2026-12-07-linux.md). Lab keys and test certificates are made fresh each run, and the SNI is www.fieldlab.test.

- 2026-12-06-fet-first-packets.jsonl: the rivals (privacy.TestFirstPackets).
- 2026-12-06-fet-first-packets-solomon.jsonl: Cuven Solomon (privacy.TestFirstPacketsSolomon). The app engine runs against cuven-wg-relay built at 00152ed, in IP mode (installer default, no SNI) and --domain mode (recommended, SNI in clear).

| protocol | mode | transport | n | first-payload sizes (B) |
|---|---|---|---|---|
| hysteria2 | brutal | udp | 12 | 1250 |
| hysteria2 | bbr | udp | 12 | 1250 |
| tuic-v5 | bbr | udp | 12 | 1280 |
| vless-reality | vision | tcp | 12 | 1727–1823 |
| trojan | default | tcp | 12 | 1527 |
| shadowsocks-2022 | 2022-blake3-aes-128-gcm | tcp | 12 | 266–968 |
| amneziawg | junk | udp | 12 | 41–70 (a junk packet: Jc junk packets of Jmin–Jmax bytes precede the handshake) |
| amneziawg | no-junk | udp | 12 | 264 (the handshake initiation with S1 padding; S1 is drawn per render) |
| wireguard | default | udp | 12 | 148 |
| solomon-https3 | ip | udp | 12 | 1280 |
| solomon-https3 | domain | udp | 12 | 1280 |
| solomon-tcp | ip | tcp | 12 | 1701–1797 |
| solomon-tcp | domain | tcp | 12 | 1727–1823 |

NaiveProxy: 未测（实验环境无法获取 NaiveProxy 客户端）.
