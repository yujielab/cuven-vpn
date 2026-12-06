Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 10, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-turbo**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); turbo (极速模式): the client asks for 1× the path's downlink rate, as the Brutal row states the path rate; relay sender otherwise bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.

Commit 1ffe46ea7106a92e65f08beebf14d04480e3948a. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 0d0395f09ed4ee886eac3acbf2d30ac1ef3152e0d5a40548fe5fe7e5b9313acc
- cuven-rome-relay sha256 ff031e48c9a43dfea4f8b372cfe6d375a5bccab16b741c260cb0d6f734b881b9
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 7a36ddae36eaf9fc85d100e8dc3189a643ad6e4ecae2cd82eead76e7b6508584


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms |
|---|---|
| rome-turbo | 19.16 / 19.25 (19.18 [19.15, 19.21], n=10) |

