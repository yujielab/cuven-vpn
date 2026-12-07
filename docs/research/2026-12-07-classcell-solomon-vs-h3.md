# Classifier cell: Solomon 标准 vs plain HTTP/3 browsing, with the nested inner-TLS cell

Lab result on dev 08b4fe91 (tlab, 2026-12-07). Raw tables are in
`core/internal/fieldlab/privacy/classcell/results/2026-12-07-nested/`. The traces stay out of git.

## Setup

- **Arms.**
  - Solomon 标准 with the current defaults (shape, fullpad, ack-shape, TCP-TERM on): `solomon-trm`.
  - The same without TCP-TERM: `solomon-v3`.
  - The baseline class: plain HTTP/3 browsing (quic-go http3, h3-browse-v1): `plain-h3`.
  - Each arm also has a `-nested` variant (below).
- **Path.** fieldlab's runner: fieldlab.UDPProxy on a clean 20 Mbit/s, 80 ms path, 1-BDP queue, MTU 1500.
  Solomon uses the HTTPS/3 carrier and inner MTU 1280.
- **Workload.** The same seeded browse+bulk for every arm: 4 page loads of 3–6 parallel responses with think time,
  then a 2 s bulk download. Seeds 1–100 per arm, so the workloads match trace by trace.
- **Capture.** tcpdump on the client side of the proxy, reduced to sizes, directions, times and classes
  (advlab `capture.ReadPcap`).
- **Classifier.** The same battery as 43037c44 (advlab/classify): CUMUL features, L2 logistic regression and
  AdaBoost stumps, stratified 5-fold, 500 bootstrap resamples of the out-of-fold AUC.
- **n.** 100 traces per arm, against 200 in 43037c44, because each trace took about 16 s to capture.
- **Nested inner-TLS cell** (after Xue et al., USENIX Security 2024).
  - The `-nested` arms open a fresh inner connection for every page load: inner TLS for Solomon, a fresh QUIC
    connection for plain HTTP/3.
  - `TestNested` cuts each trace into burst-start windows: the first 12 records after a gap of at least 150 ms.
    Each record is a signed size plus log1p of the gap in ms.
  - It scores every window on its own, and every trace by the mean over its windows.

## AUC

Classcell (whole trace, CUMUL), AUC with 95 % CI:

| comparison | n | logistic | AdaBoost stumps |
|---|---|---|---|
| oracle: same synthetic model | 200 / 200 | 0.468 [0.417, 0.523] | 0.502 [0.448, 0.554] |
| oracle: different synthetic models | 200 / 200 | 1.000 | 1.000 |
| solomon-v3 vs plain-h3 | 100 / 100 | 0.998 [0.994, 1.000] | 1.000 |
| solomon-trm vs plain-h3 | 100 / 100 | 1.000 | 1.000 |
| solomon-trm vs solomon-v3 | 100 / 100 | 1.000 | 1.000 |

Nested inner-TLS cell (burst-start windows):

| comparison | window logistic | window stumps | trace-mean logistic | trace-mean stumps |
|---|---|---|---|---|
| solomon-v3-nested vs plain-h3-nested | 0.997 | 1.000 | 1.000 | 1.000 |
| solomon-trm-nested vs plain-h3-nested | 0.998 | 1.000 | 1.000 | 0.990 |
| solomon-v3-nested vs plain-h3 | 0.999 | 1.000 | 1.000 | 0.990 |
| solomon-trm-nested vs plain-h3 | 0.996 | 1.000 | 1.000 | 0.991 |
| control: solomon-v3 vs plain-h3 | 0.935 | 1.000 | 0.999 | 0.992 |
| control: solomon-trm vs plain-h3 | 0.923 | 1.000 | 1.000 | 0.999 |

There are about 500 windows per arm.

## Read

- Solomon is fully separable from plain HTTP/3 browsing on this path. The 43037c44 ceiling is unchanged.
- The nested inner-TLS cell adds detection only at window level, and only for logistic regression:
  0.92–0.94 without nesting, 0.996–0.999 with it. Per trace, and for stumps, the non-nested arms are already at
  the ceiling, so nesting cannot add anything there.

## The three remaining tells

Per-trace medians, same workload:

1. **Volume and duration.**

   | arm | up | down | duration |
   |---|---|---|---|
   | plain-h3 | 114 kB | 8.9 MB | 8.0 s |
   | solomon-trm | 521 kB | 26.7 MB | 15.7 s |
   | solomon-v3 | 1115 kB | 11.4 MB | 10.3 s |

   trm now sends about 3× plain-h3's download and about 4.6× its upload, and takes twice as long. This comes
   from the fullpad and shape cover traffic. Pre-merge (43037c44), trm matched plain-h3 at 109 kB / 9.3 MB.
2. **Upstream non-ACK sizes.**
   - plain-h3's upstream is at least 93 % 28–35 B ACK packets.
   - trm adds 128, 79 and 135 B packets (8.5 %, 3.9 %, 3.0 % of upstream).
   - v3 adds 169, 317 and 561 B packets (17 %, 15 %, 4 %).
3. **Downstream full-size ladder.**
   - Solomon's full datagrams are 1436 B (81 % of downstream for trm), with 1326, 1389 and 1420 B.
   - plain-h3 uses 1441 B (61 %), with 1280, 1366, 1409 and 1430 B.

## No fix before the freeze

All three tells come from the cover and shaping design (cover volume, upstream envelope sizes, the datagram
ladder). None is a one-line setting that could be changed safely before the freeze.

## Caveats

- Rivals (hysteria2 + Salamander, tuic-v5, vless-reality-vision) against their own cover traffic: **not run**,
  unless a row is added below. So this report does not say whether the separation is specific to Solomon or
  common to obfuscated proxies.
- This is one clean lab path with one synthetic workload. AUC 1.0 here is an upper bound for a classifier
  trained on matching traffic, not a field measurement.
- n = 100 per arm, against 200 in 43037c44.
