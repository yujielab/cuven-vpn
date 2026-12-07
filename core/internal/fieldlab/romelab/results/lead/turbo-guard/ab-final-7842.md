Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 2, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-turbo**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); turbo (极速模式): the client asks for 1× the path's downlink rate, as the Brutal row states the path rate; Rome's sender otherwise bbrq; the client's own sender (uploads) is turbo at the path's uplink rate; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.

Commit 31ec196b8750cae8df8d5602499b7a78cf55eab9. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 6b2419b09e6e99b00e80b19f9deeff19db3ccde9dbf306acc6cf85ace1e91898
- cuven-rome-relay sha256 b94cb6c0783b4864c943b2d2724b99f7d8d982a5e25cabdff9d2b31ca9702f88
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 e01aded781605fcbe605d2b456c5dece8860c87a0c7d514d67ac265e518e43ac


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 100 Mbit/s 20 ms | clean 100 Mbit/s 80 ms |
|---|---|---|
| rome-turbo | 47.55 / 90.35 (95.11 [—, —], n=1, **1 failed: no lead claim**) (1 void); errors: void: 0.11 % of packets delivered more than 5ms late (bound 0.1 %) | 48.06 / 91.31 (96.11 [—, —], n=1, **1 failed: no lead claim**) (1 void); errors: void: bridge delivery lag p99 ≤ 750µs over 337995 packets exceeds 500µs |

