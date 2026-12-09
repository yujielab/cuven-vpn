# Rome against HY2, cell by cell, before the final run (rome-builtin2 step 3, SGT 2026-12-09)

The owner's bar (12/9): 「Rome不能在任何一项测试中落后hy2」. Rome must not be behind the better of HY2-bbr and HY2-brutal in
any cell of the final run. Behind means worse with a paired CI that excludes 0; a tie at the physical ceiling is
allowed. "Rome" here is Rome as it ships after rome-builtin2: core/rome/exp's built-in switches, the relay's
losstol default, FullPad, and no held switch (docs/research/rome-builtin.md).

## Bulk goodput (down, up)

How: internal/romegoodput TestGoodputLoss in sweep mode, with the real quic-go stacks over Cuven Sim. HY2-brutal is
Hysteria's Brutal ported at the path's rate; HY2-bbr is HY2's shape with BBRv1. Paths are as speed.MatrixPaths
builds them. n=6 paired seeds. Δ is Rome against Brutal (the better HY2 row in every bulk cell) with a 95 % CI.

```
ROME_GOODPUT_SWEEP=1 ROME_GOODPUT_N=6 ROME_GOODPUT_LOSS=0.10 [ROME_GOODPUT_RTT_MS=300 | ROME_GOODPUT_QUEUE_BYTES=2500000 |
ROME_GOODPUT_POLICED=1] go test -tags sim -run TestGoodputLoss -v ./internal/romegoodput
```

| Path | Dir | Brutal | HY2-bbr | Rome | Δ vs Brutal [CI] | Verdict |
|---|---|---|---|---|---|---|
| clean | down | 19.10 | 18.64 | 19.25 | +0.76 % [0.11, 1.41] | ahead |
| clean | up | 19.03 | 18.59 | 19.19 | +0.83 % [0.59, 1.07] | ahead |
| loss1 | down | 19.03 | 18.68 | 19.21 | +0.92 % [0.47, 1.37] | ahead |
| loss1 | up | 19.04 | 18.66 | 19.19 | +0.78 % [0.37, 1.19] | ahead |
| loss3 | down | 19.07 | 18.65 | 19.22 | +0.80 % [−0.15, 1.74] | tie |
| loss3 | up | 18.93 | 18.60 | 19.13 | +1.07 % [−0.06, 2.20] | tie |
| loss10 | down | 19.22 | 17.12 | 18.88 | −1.77 % [−3.50, −0.03]; n=8: −0.80 % [−1.59, −0.01] | **BEHIND** |
| loss10 | up | 19.09 | 17.06 | 18.88 | −1.07 % [−1.95, −0.19]; n=8: −0.90 % [−1.82, 0.02] | **BEHIND** (marginal) |
| rtt150 | down | 18.61 | 18.43 | 19.25 | +3.45 % [2.70, 4.20] | ahead |
| rtt150 | up | 18.49 | 18.38 | 19.19 | +3.78 % [2.87, 4.69] | ahead |
| rtt300 | down | 18.25 | 18.09 | 19.24 | +5.41 % [4.53, 6.29] | ahead |
| rtt300 | up | 18.08 | 18.04 | 19.19 | +6.20 % [3.75, 8.65] | ahead |
| bloated | down | 19.25 | 18.65 | 19.24 | −0.03 % [−0.03, −0.02] | tie at the ceiling (both 1.001 of it) |
| bloated | up | 19.20 | 18.62 | 19.19 | −0.02 % [−0.03, −0.02] | tie at the ceiling (0.998 each) |
| policed | down | 9.38 | 9.51 | 9.65 | +2.97 % [−0.82, 6.76] | tie (ahead of HY2-bbr too) |
| policed | up | 9.66 | 9.47 | 9.58 | −0.63 % [−6.06, 4.80] | tie |
| udpblock | both | — | — | carrier T | HY2 is QUIC only and has no TCP fallback | ahead (HY2 fails) |

Queues while ahead: Rome 4–20 ms, Brutal 79 ms (rtt300: 299 ms), HY2-bbr 2–62 ms.

### loss10: what fixes cost

With cc-lt-bias (losstol paces above the compensated rate), n=8, against Brutal, with Rome's queue:

| Row | down | up |
|---|---|---|
| defaults | −0.80 % [−1.59, −0.01], 3.7 ms | −0.90 % [−1.82, 0.02], 4.4 ms |
| + cc-lt-bias=1 | −1.16 % [−2.10, −0.22], 9.9 ms | −0.65 % [−1.73, 0.44], 6.2 ms |
| + cc-lt-bias=2 | −0.49 % [−1.69, 0.72], 10.3 ms | −0.51 % [−1.34, 0.32], 8.9 ms |
| + cc-lt-bias=3 | −0.60 % [−1.71, 0.51], 5.9 ms | −0.60 % [−1.64, 0.43], 6.9 ms |

The bias makes goodput a tie, but each millisecond of queue it adds costs RPM on the same path. HY2-bbr keeps 2 ms
there, as it doesn't fill the line. The loss10 rpm cell is measured next (rpmlab now takes loss paths), then a bias
gated on the queue it builds.

## Working latency (rpm, rpm-up)

How: internal/rometest/rpmlab TestRPM. It runs the product client's Session and a real relay over a user-space
bottleneck, 20 Mbit/s, 80 ms. The HY2-bbr shape is BBRv1 both ways with every built-in off. Brutal keeps its queue
full (79 ms in every bulk cell above), so HY2-bbr is the better HY2 row for rpm. n=6, medians, out of 750.

| Path | rpm (down) HY2-bbr / Rome | rpm-up HY2-bbr / Rome | Verdict |
|---|---|---|---|
| clean | 423 / 665 | 429 / 677 | ahead (+57 %) |
| bloated | 429 / 664 | 443 / 673 | ahead (+52 %) |
| loss1 | 613 / 662 | 624 / 671 | ahead (+8 %) |
| loss3 | 702 / 664 | 705 / 674 | **BEHIND** (−5.4 % / −4.4 %) |
| loss10 | 708 / 653 | 709 / 661 | **BEHIND** (−7.8 % / −6.8 %) |
| rtt150 | 320 / 372 | 316 / 374 | ahead (+16 % / +18 %; limit 400) |
| rtt300 | 189 / 192 | 190 / 192 | ahead, near the limit (200) |
| policed | 712 / 710 | 715 / 714 | tie (−0.3 %, medians; neither keeps a queue behind the policer) |

Where the loss3/loss10 gap comes from (per-run breakdown, n=3): the bottleneck queue. Rome keeps 7–8 ms at clean and at
loss10 (BBR's probe cycle). HY2-bbr keeps 49–60 ms clean but 1.4 ms at loss10, because there it delivers only
17.2 Mbit/s against Rome's 19.0. The rest (end hosts) is 3–4 ms for both. cc-lt-bias=3 makes rpm worse (616–634).

### loss10: goodput and rpm pull apart

At 10 % random loss before the queue the arrivals are thinned at random. Keeping the line at Brutal's ceiling needs a
few packets queued (about 4 ms or more), while an rpm tie with HY2-bbr needs about 1.5 ms. A prototype that capped the
inner BBR's probe gain and trimmed its rate (cc-lt-quiet, measured and reverted) shows it, n=6 sim:

| Row, loss10 | down vs Brutal, queue | up vs Brutal, queue |
|---|---|---|
| defaults | −0.56 % [−1.67, 0.56], 9.0 ms | −1.21 % [−2.75, 0.33], 9.4 ms |
| gain ≤ 1.0 | −2.42 % [−4.56, −0.28], 3.0 ms | −0.64 % [−2.20, 0.91], 3.6 ms |
| gain ≤ 1.0, −2 % | −3.79 % [−9.37, 1.79], 2.4 ms | −2.43 % [−4.60, −0.26], 2.7 ms |
| gain ≤ 1.05, −1 % | −2.89 % [−5.89, 0.11], 3.5 ms | −1.09 % [−2.01, −0.17], 3.8 ms |

HY2-bbr's queue in the same runs is 1.6–3.3 ms. On a clean path the quiet rows do not shrink the queue reliably (the
window, not the pacing, sets it there). Across seed sets, the defaults' loss10 goodput lands between a tie and −1.8 %.
No single sender setting wins both loss10 cells. The open options are a flow-aware sender (quiet only while a short
request/response flow is active, which the rpm cell has and the goodput cell doesn't) or the owner's call on which cell
the bar is read against. The lab's rival rows (final-run/rivals) will say how far apart the two HY2 rows really are.

## Cost

How: internal/romecost against the real hysteria v2.14.0 (sha256 as ci.yml pins it), 40 ms each way, server and
client in their own processes, CPU-s per GB and peak memory. dl20 and ul20 are paired and interleaved, n=6; the other
cells ran one system after the other, n=5 each.

| Cell | Relay CPU/GB Rome / HY2 | Client CPU/GB Rome / HY2 | Relay peak MiB | Client peak MiB |
|---|---|---|---|---|
| dl20 | 32.55 / 30.90, +5.4 %, worse in 6/6 pairs: **BEHIND** | 22.45 / 22.19, tie | 22.7 / 25.3, ahead | 20.3 / 25.4, ahead |
| ul20 | 23.02 / 23.08, tie | 39.16 / 32.17, +22 %, 6/6 pairs; mostly the harness: fed through SOCKS as HY2's is, +1–6 % (rome-clientcpu): **BEHIND**, smaller | 22.7 / 25.2, ahead | 21.9 / 25.2, ahead |
| dlmax | 7.53 / 6.54, +15 %: **BEHIND** | 6.43 / 7.61, ahead | 53.6 / 48.5, **BEHIND** | 37.8 / 49.3, ahead |
| ulmax | 6.29 / 7.60, ahead | 5.84 / 6.80, ahead | 43.0 / 48.3, ahead | 44.4 / 47.7, ahead |
| flows10 | 6.58 / 7.10, ahead | 6.85 / 8.96, ahead | 80.4 / 77.1 (HY2 67.7–83.8), tie | 61.8 / 80.9, ahead |
| idle | 0.03 / 0.01 s in 10 s | 0.02 / 0.00 s | 21.0 / 22.5, ahead | 18.2 / 21.1, ahead |

- **Neither FullPad nor pmtu1500 is the cause.** nofullpad and pmtu1500 leave dl20 and ul20 unchanged (n=5).
  relaycost's −11.7 % on dl20 was measured with the old final row, not the defaults.
- **ul20 client: no built-in switch causes it.** CPU-s/GB, n=3 each: defaults 38.5–39.7, builtin=off 40.4–41.2,
  up-cc=off 36.6–38.5, coalesce=off 39.3–42.0, ackdec off 38.9–39.3, cc-resume=off 38.2–39.7. The gap is in the client's
  upload path itself (rome-cpu: per-wakeup cost).

## Not yet measured

connect, reconnect and page per path: no in-process HY2 arm for these; the lab's rival rows (final-run/rivals) are the reference.

Realtime is covered by R18-rome-udpfec.md (n=3). HY2 sends datagrams without FEC, so it loses what the path loses (about 19 % of echoes at 10 %); Rome with udpfec, now built in, loses 0.17 %. Ahead at loss1, loss3 and loss10; a tie on clean paths (Rome stays plain until loss appears). h3 is the goodput session's
(capsule-band, fit).

## Owners of the BEHIND cells

| Cell | Owner |
|---|---|
| loss10 down and up (bulk), rpm and rpm-up on loss3 and loss10 | rome-builtin2 (this session): a flow-aware losstol is the candidate; see "loss10: goodput and rpm pull apart" |
| dlmax relay CPU and peak | the relay-CPU session (rome-cpu2), as assigned |
| dl20 relay CPU | the relay-CPU session (rome-cpu2) |
| ul20 client CPU | rome-clientcpu |
| h3 with 1250 B origins under FullPad | the goodput session, as assigned |
