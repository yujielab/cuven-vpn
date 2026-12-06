Machine: vm, 4 CPUs. Inner TCP sender: **cubic**. n = 10, each run a fresh bridge, origin and session; a run whose bridge overflowed or lagged (p99 > 500µs) is void.

Rows:

- **rome-newreno**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is newreno; the client's own sender (uploads) is NewReno; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **rome-bbr**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **rome-turbo**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); turbo (极速模式): the client asks for 1× the path's downlink rate, as the Brutal row states the path rate; relay sender otherwise bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **hysteria2-bbr**: Hysteria 2, BBR (no bandwidth stated); masquerade, no obfs. https://v2.hysteria.network/docs/getting-started/Server/ (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): masquerade: 'One of the keys to Hysteria's censorship resistance is its ability to masquerade as standard HTTP/3 traffic' — the server proxies unauthenticated requests to a real site. https://v2.hysteria.network/docs/advanced/Full-Server-Config/#bandwidth (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): personal use: no bandwidth or ignoreClientBandwidth on the server, the bandwidth only in the client. Congestion here: BBR (the client states no bandwidth, so both directions use the default non-Brutal controller, bbr). Lab: The certificate comes from a per-run test CA (no public CA serves a .test name); the client trusts that CA explicitly, as it would trust a public CA, and never skips verification. obfs (Salamander) is off: the docs keep it for networks that block QUIC outright, and it replaces the HTTP/3 masquerade. A separate cell can add it. The masquerade upstream is the lab site; insecure: true because it is reached by address with the test certificate.
- **hysteria2-brutal**: Hysteria 2, Brutal at 20/20 Mbit/s = the emulated path rate (best case for Brutal); masquerade, no obfs. https://v2.hysteria.network/docs/getting-started/Server/ (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): masquerade: 'One of the keys to Hysteria's censorship resistance is its ability to masquerade as standard HTTP/3 traffic' — the server proxies unauthenticated requests to a real site. https://v2.hysteria.network/docs/advanced/Full-Server-Config/#bandwidth (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): personal use: no bandwidth or ignoreClientBandwidth on the server, the bandwidth only in the client. Congestion here: Brutal (the client states the path's real up and down rates). Lab: The certificate comes from a per-run test CA (no public CA serves a .test name); the client trusts that CA explicitly, as it would trust a public CA, and never skips verification. obfs (Salamander) is off: the docs keep it for networks that block QUIC outright, and it replaces the HTTP/3 masquerade. A separate cell can add it. The masquerade upstream is the lab site; insecure: true because it is reached by address with the test certificate.

Commit 75fc329cf161f6f85f11d2fed17277c16df11090. Executed binaries (SHA-256):

- cuven-rome-labclient sha256 0d0395f09ed4ee886eac3acbf2d30ac1ef3152e0d5a40548fe5fe7e5b9313acc
- cuven-rome-relay sha256 ff031e48c9a43dfea4f8b372cfe6d375a5bccab16b741c260cb0d6f734b881b9
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- romelab.test (origin and driver roles) sha256 7a36ddae36eaf9fc85d100e8dc3189a643ad6e4ecae2cd82eead76e7b6508584


Bulk goodput, download, 30s after a warm-up of max(5 s, 20 RTT) — p50 / p95 Mbit/s (mean [95 % CI], n)

| Protocol | clean 20 Mbit/s 80 ms |
|---|---|
| rome-newreno | 19.23 / 19.23 (19.23 [19.23, 19.23], n=9, **1 failed: no lead claim**) (1 void); errors: void: 0.13 % of packets delivered more than 5ms late (bound 0.1 %) |
| rome-bbr | 18.64 / 18.66 (18.63 [18.61, 18.66], n=10) |
| rome-turbo | 19.15 / 19.30 (19.16 [19.09, 19.24], n=9, **1 failed: no lead claim**) (1 void); errors: void: 0.22 % of packets delivered more than 5ms late (bound 0.1 %) |
| hysteria2-bbr | 18.67 / 18.69 (18.67 [18.66, 18.67], n=10) |
| hysteria2-brutal | 19.18 / 19.23 (19.17 [19.14, 19.21], n=10) |

