Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 5, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-bbr**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: Rome's QUIC sender is bbrq; the client's own sender (uploads) is BBRv1 with PROBE_RTT at 0.75 of the BDP (bbrq); key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.

Commit 3c9c99573b955ef52a4335d6ebc052d555cd7cfe. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 27f6d00e19a7a754c1c6b22aebf1b422f3195c5c8c30a7eb9394b4298371e385
- cuven-rome-relay sha256 4a6923574cc5ce338bbabd4282a216cbfff679a2b63325180ef09b64f344d749
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 4bd3f941fee18bdfb32caf3fa32fa97e197a160d7d68893290e164708f0f1125


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms |
|---|---|
| rome-bbr | 18.99 / 19.02 (18.90 [18.69, 19.10], n=5) |

