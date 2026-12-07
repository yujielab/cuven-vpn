Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 5, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-bbr**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: Rome's QUIC sender is bbrq; the client's own sender (uploads) is BBRv1 with PROBE_RTT at 0.75 of the BDP (bbrq); key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **hysteria2-bbr**: Hysteria 2, BBR (no bandwidth stated); masquerade, no obfs. https://v2.hysteria.network/docs/getting-started/Server/ (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): masquerade: 'One of the keys to Hysteria's censorship resistance is its ability to masquerade as standard HTTP/3 traffic' — the server proxies unauthenticated requests to a real site. https://v2.hysteria.network/docs/advanced/Full-Server-Config/#bandwidth (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): personal use: no bandwidth or ignoreClientBandwidth on the server, the bandwidth only in the client. Congestion here: BBR (the client states no bandwidth, so both directions use the default non-Brutal controller, bbr). Lab: The certificate comes from a per-run test CA (no public CA serves a .test name); the client trusts that CA explicitly, as it would trust a public CA, and never skips verification. obfs (Salamander) is off: the docs keep it for networks that block QUIC outright, and it replaces the HTTP/3 masquerade. A separate cell can add it. The masquerade upstream is the lab site; insecure: true because it is reached by address with the test certificate.

Commit cc7fa4f09af4decd49e482f050caac0a06d2d329. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 27f6d00e19a7a754c1c6b22aebf1b422f3195c5c8c30a7eb9394b4298371e385
- cuven-rome-relay sha256 4a6923574cc5ce338bbabd4282a216cbfff679a2b63325180ef09b64f344d749
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 4bd3f941fee18bdfb32caf3fa32fa97e197a160d7d68893290e164708f0f1125


Bulk goodput, upload (counted at the receiver), 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms |
|---|---|
| rome-bbr | 18.56 / 18.57 (18.56 [18.55, 18.58], n=4, **1 failed: no lead claim**) (1 void); errors: void: 0.12 % of packets delivered more than 5ms late (bound 0.1 %) |
| hysteria2-bbr | 18.60 / 18.60 (18.60 [18.59, 18.60], n=5) |

