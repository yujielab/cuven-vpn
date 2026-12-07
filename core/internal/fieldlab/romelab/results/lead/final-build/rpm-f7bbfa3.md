Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 5, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-bbr**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: Rome's QUIC sender is bbrq; the client's own sender (uploads) is BBRv1 with PROBE_RTT at 0.75 of the BDP (bbrq); key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.

Commit 347c3b95db17d9d819a35c9584e0c411e29fd6b2. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 6b2419b09e6e99b00e80b19f9deeff19db3ccde9dbf306acc6cf85ace1e91898
- cuven-rome-relay sha256 b94cb6c0783b4864c943b2d2724b99f7d8d982a5e25cabdff9d2b31ca9702f88
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 e01aded781605fcbe605d2b456c5dece8860c87a0c7d514d67ac265e518e43ac


Round trips per minute under a bulk download (higher is better) — p50 / p95 RPM (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms | bloat 1 s FIFO |
|---|---|---|
| rome-bbr | 553 / 560 (552 [539, 564], n=5); download 19.1 Mbit/s | 560 / 574 (556 [533, 579], n=5); download 19.1 Mbit/s |

