Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 5, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-bbr**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: Rome's QUIC sender is bbrq; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **rome-bbr1**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: Rome's QUIC sender is bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **hysteria2-bbr**: Hysteria 2, BBR (no bandwidth stated); masquerade, no obfs. https://v2.hysteria.network/docs/getting-started/Server/ (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): masquerade: 'One of the keys to Hysteria's censorship resistance is its ability to masquerade as standard HTTP/3 traffic' — the server proxies unauthenticated requests to a real site. https://v2.hysteria.network/docs/advanced/Full-Server-Config/#bandwidth (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): personal use: no bandwidth or ignoreClientBandwidth on the server, the bandwidth only in the client. Congestion here: BBR (the client states no bandwidth, so both directions use the default non-Brutal controller, bbr). Lab: The certificate comes from a per-run test CA (no public CA serves a .test name); the client trusts that CA explicitly, as it would trust a public CA, and never skips verification. obfs (Salamander) is off: the docs keep it for networks that block QUIC outright, and it replaces the HTTP/3 masquerade. A separate cell can add it. The masquerade upstream is the lab site; insecure: true because it is reached by address with the test certificate.

Commit 4e13ba2ae09a361e99f24abfae81e43e4e168f64+dirty. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 e405b71ebc49165f7f23971c31abfea7dabb9181e7e7e0ff8e14d7477f38d0ba
- cuven-rome-relay sha256 2994dcfbf2c9eb3030b934d617cce1ea5a31a0ee0efc4ca896f04f17b2cbcb94
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 a30f39ee90380a49ce058f0afe62100123dc3f95808f5bf49d549ca9a80c39e3


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms | 3 % loss | 10 % loss |
|---|---|---|---|
| rome-bbr | 19.19 / 19.20 (19.18 [19.16, 19.20], n=5) | 18.64 / 18.68 (18.65 [18.59, 18.70], n=4, **1 failed: no lead claim**) (1 void); errors: void: bridge delivery lag p99 ≤ 925µs over 67866 packets exceeds 500µs | 17.24 / 17.40 (17.34 [17.11, 17.56], n=3, **2 failed: no lead claim**) (2 void); errors: void: 0.21 % of packets delivered more than 5ms late (bound 0.1 %); void: 0.15 % of packets delivered more than 5ms late (bound 0.1 %) |
| rome-bbr1 | 18.68 / 18.70 (18.68 [18.66, 18.71], n=5) | 18.41 / 18.54 (18.41 [18.27, 18.55], n=5) | 17.23 / 17.33 (17.29 [17.16, 17.42], n=3, **2 failed: no lead claim**) (2 void); errors: void: 0.33 % of packets delivered more than 5ms late (bound 0.1 %); void: 0.19 % of packets delivered more than 5ms late (bound 0.1 %) |
| hysteria2-bbr | 18.65 / 18.68 (18.66 [18.64, 18.68], n=5) | 18.55 / 18.59 (18.45 [18.24, 18.67], n=5) | 17.27 / 17.35 (17.26 [17.07, 17.44], n=4, **1 failed: no lead claim**) (1 void); errors: void: 0.15 % of packets delivered more than 5ms late (bound 0.1 %) |

