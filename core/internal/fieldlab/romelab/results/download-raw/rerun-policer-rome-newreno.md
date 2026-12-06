Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 10, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-newreno**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is newreno; the client's own sender (uploads) is NewReno; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.

Commit 1ffe46ea7106a92e65f08beebf14d04480e3948a. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 0d0395f09ed4ee886eac3acbf2d30ac1ef3152e0d5a40548fe5fe7e5b9313acc
- cuven-rome-relay sha256 ff031e48c9a43dfea4f8b372cfe6d375a5bccab16b741c260cb0d6f734b881b9
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 7a36ddae36eaf9fc85d100e8dc3189a643ad6e4ecae2cd82eead76e7b6508584


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | policer 10 Mbit/s |
|---|---|
| rome-newreno | 8.25 / 8.30 (8.26 [8.24, 8.29], n=7, **3 failed: no lead claim**) (3 void); errors: void: 0.10 % of packets delivered more than 5ms late (bound 0.1 %); void: 0.17 % of packets delivered more than 5ms late (bound 0.1 %) |

