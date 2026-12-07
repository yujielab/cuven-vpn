Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 5, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-turbo**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); turbo (极速模式): the client asks for 1× the path's downlink rate, as the Brutal row states the path rate; Rome's sender otherwise bbrq; the client's own sender (uploads) is turbo at the path's uplink rate; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **hysteria2-brutal**: Hysteria 2, Brutal at 20/20 Mbit/s = the emulated path rate (best case for Brutal); masquerade, no obfs. https://v2.hysteria.network/docs/getting-started/Server/ (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): masquerade: 'One of the keys to Hysteria's censorship resistance is its ability to masquerade as standard HTTP/3 traffic' — the server proxies unauthenticated requests to a real site. https://v2.hysteria.network/docs/advanced/Full-Server-Config/#bandwidth (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): personal use: no bandwidth or ignoreClientBandwidth on the server, the bandwidth only in the client. Congestion here: Brutal (the client states the path's real up and down rates). Lab: The certificate comes from a per-run test CA (no public CA serves a .test name); the client trusts that CA explicitly, as it would trust a public CA, and never skips verification. obfs (Salamander) is off: the docs keep it for networks that block QUIC outright, and it replaces the HTTP/3 masquerade. A separate cell can add it. The masquerade upstream is the lab site; insecure: true because it is reached by address with the test certificate.

Commit 8c2c5515b6ce6b0db2012a7cb2ba14dadeb7230e. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 156bd5f08a336b18d71877cfb15f0fbed4c2e3f04941e1b8e9e2ecef23f121f6
- cuven-rome-relay sha256 24868f67342fd2545c74a2881eb0b849b3b254057ae343c210cf7fbe15d1eabf
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 20688cbeb417b7dfbb3863d43bc0e65ddf46c9024d54f3fb1cfde2b7a6678550


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 100 Mbit/s 20 ms | 10 % loss | policer 10 Mbit/s | bloat 1 s FIFO |
|---|---|---|---|---|
| rome-turbo | 96.06 / 96.11 (96.07 [96.02, 96.12], n=4, **1 failed: no lead claim**) (1 void); errors: void: 0.12 % of packets delivered more than 5ms late (bound 0.1 %) | 19.20 / 19.23 (19.20 [19.16, 19.23], n=5) | 9.58 / 9.68 (9.57 [9.44, 9.69], n=5) | 19.22 / 19.23 (19.20 [19.13, 19.28], n=4, **1 failed: no lead claim**) (1 void); errors: void: 0.10 % of packets delivered more than 5ms late (bound 0.1 %) |
| hysteria2-brutal | 0.00 / 96.18 (96.13 [95.00, 97.26], n=2, **3 failed: no lead claim**) (3 void); errors: void: 0.13 % of packets delivered more than 5ms late (bound 0.1 %); void: 0.14 % of packets delivered more than 5ms late (bound 0.1 %) | 19.14 / 19.23 (19.17 [19.05, 19.28], n=4, **1 failed: no lead claim**) (1 void); errors: void: 0.14 % of packets delivered more than 5ms late (bound 0.1 %) | 9.01 / 9.53 (9.35 [8.61, 10.09], n=3, **2 failed: no lead claim**) (2 void); errors: void: 0.12 % of packets delivered more than 5ms late (bound 0.1 %); void: 0.17 % of packets delivered more than 5ms late (bound 0.1 %) | 19.26 / 19.26 (19.26 [19.26, 19.26], n=5) |

