Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 5, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-turbo**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); turbo (极速模式): the client asks for 1× the path's downlink rate, as the Brutal row states the path rate; Rome's sender otherwise bbrq; the client's own sender (uploads) is turbo at the path's uplink rate; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.

Commit d6900bffad958d7066e26a909655b6ef0a9948e3. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 156bd5f08a336b18d71877cfb15f0fbed4c2e3f04941e1b8e9e2ecef23f121f6
- cuven-rome-relay sha256 24868f67342fd2545c74a2881eb0b849b3b254057ae343c210cf7fbe15d1eabf
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 20688cbeb417b7dfbb3863d43bc0e65ddf46c9024d54f3fb1cfde2b7a6678550


Round trips per minute under a bulk download (higher is better) — p50 / p95 RPM (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms | bloat 1 s FIFO |
|---|---|---|
| rome-turbo | 659 / 664 (661 [652, 669], n=3, **2 failed: no lead claim**) (2 void); download 19.2 Mbit/s; errors: void: 0.11 % of packets delivered more than 5ms late (bound 0.1 %); void: 0.13 % of packets delivered more than 5ms late (bound 0.1 %) | 658 / 659 (659 [658, 660], n=3, **2 failed: no lead claim**) (2 void); download 19.2 Mbit/s; errors: void: 0.10 % of packets delivered more than 5ms late (bound 0.1 %); void: 0.11 % of packets delivered more than 5ms late (bound 0.1 %) |

