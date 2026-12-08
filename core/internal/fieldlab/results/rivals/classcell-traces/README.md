# Classcell rival and baseline traces (kept to avoid re-measuring)

The traces come from `core/internal/fieldlab/privacy/classcell`, tags `fieldlab advlab tcpterm`, on dev 08b4fe91
plus the hysteria arm (6f48f008). The setup is the same as in docs/research/2026-12-07-classcell-solomon-vs-h3.md:
- seeds 1–100;
- browse+bulk workload; Solomon and Hysteria 2 carry it as HTTPS/2, plain HTTP/3 as HTTP/3;
- a clean path (20 Mbit/s, 80 ms, 1-BDP queue, MTU 1500).

Each archive holds `<arm>/NNNN.jsonl` advlab traces (sizes, directions, times, classes; no payload).

| archive | arm |
|---|---|
| hysteria2-salamander-08b4fe91-n100.tar.gz | Hysteria 2 (BBR, no bandwidth stated), Salamander on both sides, SOCKS5 inbound |
| plain-h3-08b4fe91-n100.tar.gz | plain HTTP/3 browsing (quic-go http3), the baseline class |

To reuse them, extract into CLASSCELL_OUT and run TestClassify.
