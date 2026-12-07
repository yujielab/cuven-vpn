# Interleaved null-control calibration (2026-12-07)

我们自己的分类器，不代表审查系统. Exploratory: this calibrates R2's controls and is not a protocol result.

TestNullCapture captured these rows at decide 13c23f4c, and TestNullAnalyse analysed them at cf2517a1.
- **Arms:** two identical Solomon arms, cover 关闭, first contact.
- **Workload:** a 300 B request, then 40 KB of inner Reno.
- **Path:** 30 ms each way through the in-process Relay.
- **Order:** shuffled within each round.
- **Processes:** 40 blocks of 5 rounds, each block a fresh process. That gives 200 traces per arm.
- **Carriers:** HTTPS/3 and TCP.
- **Machine:** linux/amd64, 4 CPUs.

The rows are:
- the interleaved null (A against B);
- the interleaved split (A's rounds split into two equal halves by a seeded random permutation);
- the drift control (A's first half against its second half, about an hour apart).

Every row's method note gives the in-block drift statistics.
