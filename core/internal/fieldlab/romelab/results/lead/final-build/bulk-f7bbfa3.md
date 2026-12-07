Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 5, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-bbr**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: Rome's QUIC sender is bbrq; the client's own sender (uploads) is BBRv1 with PROBE_RTT at 0.75 of the BDP (bbrq); key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.

Commit f7bbfa3dc8d8779e2d82eddb32a19e30a3e016d8. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 6b2419b09e6e99b00e80b19f9deeff19db3ccde9dbf306acc6cf85ace1e91898
- cuven-rome-relay sha256 b94cb6c0783b4864c943b2d2724b99f7d8d982a5e25cabdff9d2b31ca9702f88
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 e01aded781605fcbe605d2b456c5dece8860c87a0c7d514d67ac265e518e43ac


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms | 3 % loss | 10 % loss |
|---|---|---|---|
| rome-bbr | 19.09 / 19.10 (19.09 [19.07, 19.10], n=5) | 18.67 / 18.74 (18.68 [18.62, 18.74], n=5) | 17.36 / 17.42 (17.36 [17.26, 17.47], n=4, **1 failed: no lead claim**) (1 void); errors: void: 0.10 % of packets delivered more than 5ms late (bound 0.1 %) |

Bulk goodput, upload (counted at the receiver), 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms | 3 % loss | 10 % loss |
|---|---|---|---|
| rome-bbr | 19.05 / 19.05 (19.05 [19.04, 19.05], n=5) | 18.61 / 18.67 (18.61 [18.53, 18.69], n=4, **1 failed: no lead claim**) (1 void); errors: void: 0.14 % of packets delivered more than 5ms late (bound 0.1 %) | 17.43 / 17.50 (17.39 [17.22, 17.57], n=5) |

