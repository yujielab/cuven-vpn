# Rome after the improvements, measured again (2026-12-06)

The owner confirmed four changes after the first comparison with Hysteria 2. The Rome rows whose behaviour they change
were measured again on the same emulated paths, with the same cells and seeds. The relay and lab client are from
6a5ce75: `+dirty` in the files is the continuity package's build label, a test file. Hysteria 2 rows come from the
first comparison, and the check below shows they have not drifted.

- **Rome's connections send with BBRv1 by default** (`-rome-quic-cc`; was the relay's `-quic-cc`, NewReno by default).
  `rome-bbr` is now Rome's default configuration.
- **Resume buffers:** 8 MiB per flow by default (was 1 MiB), 32 MiB per session and 256 MiB per server. The lab
  client's stream window is 6 MiB, as ROME-v1 §6.5 now advises.
- **Turbo compensates random loss but not the loss of its own queue** (ROME-v1 §9.2). The relay caps the rate just
  under what the line delivered after a round whose lowest RTT shows a standing queue.
- **Finished flows** release their slot and destination at once. This is not measured here; the tests cover it.

## Findings

1. **Turbo keeps Brutal's speed and drops its waste and its queue.**
   - Download at 20 Mbit/s, 80 ms: 19.21 to 19.23 Mbit/s on every random-loss path. Brutal gets 19.15 to 19.19.
   - Bytes on the wire per payload byte at 100 Mbit/s: 1.051. Before the change turbo sent 1.250, Brutal 1.166.
   - Round trips per minute under its own download: 607 on the normal queue and 609 on the 1 s FIFO. Before the
     change turbo got 372 and 149, Brutal 372 and 152, Hysteria 2 BBR 509 and 519.
   - What it loses: at 100 Mbit/s and 20 ms it delivered 95.4 Mbit/s against Brutal's 96.0 (−0.6 %). On a short path,
     RTT noise near the 3 ms queue threshold makes the cap drain a little too often. A fluid model with 3 ms of jitter
     puts this at −0.3 %. A gentler drain (98 %) overflowed the queue by up to 20 % in the same model, so the
     constants stay.
   - On the 10 Mbit/s policer, turbo gets 9.61 [9.53, 9.69] against Brutal's 9.73 [9.42, 10.03]; the intervals
     overlap. A policer drops without queueing, so the guard does not see it, and turbo behaves as before.
2. **Rome's default now matches Hysteria 2's default.** `rome-bbr` and `hysteria2-bbr` overlap on every path:
   - clean: 18.65 against 18.67 Mbit/s;
   - 1 % loss: 18.90 against 18.90;
   - 3 % loss: 18.43 against 18.49;
   - 10 % loss: 17.27 against 17.17.

   Under the old default, NewReno, the 3 % and 10 % paths gave 1.22 and 0.61 Mbit/s. Round trips per minute are
   level with Hysteria 2 BBR: 512 against 509 on the normal queue, 508 against 519 on the 1 s FIFO. The first pass
   gave `rome-bbr` 490 and 488, measured beside other cells.
3. **Resumption now holds where it failed.**

   | Cell | 1 MiB buffer (first comparison) | New defaults |
   |---|---|---|
   | 4a: path lost at 100 Mbit/s | 0 of 10 on carrier Q, 0 of 10 on T | 10 of 10 on both |
   | 4b: path lost with a slow reader | 0 of 10 on carrier Q, 0 of 10 on T | 10 of 10 on both |

   Longest stall in cell 4a: 3.17 s on Q, 4.11 s on T. With a 1 s ping, a path counts as dead after 3 s without an
   answer. The cost is a buffer of up to 8 MiB per flow that is ahead of its client, now bounded per session and per
   server.

## Download, 20 Mbit/s and 80 ms (the policer row: 100 Mbit/s with a 10 Mbit/s policer)

p50 / p95 Mbit/s (mean [95 % interval], n), 30 s after warm-up, inner TCP sender CUBIC. The Rome rows are the new
runs. The Hysteria 2 rows are the first comparison (`2026-12-06-download.md`). Turbo's lossy cells and `rome-bbr` at
3 % loss come from the runs made alone (see Method).

| Row | clean | 1 % loss | 3 % loss | 10 % loss | policer 10 Mbit/s | bloat 1 s FIFO |
|---|---|---|---|---|---|---|
| rome-bbr (new default) | 18.65 / 18.67 (18.65 [18.64, 18.66], n=10) | 18.94 / 18.98 (18.90 [18.83, 18.96], n=10) | 18.38 / 18.57 (18.43 [18.34, 18.52], n=9, 1 void) | 17.28 / 17.38 (17.27 [17.17, 17.36], n=10) | 9.47 / 9.58 (9.51 [9.46, 9.56], n=8, 2 void) | 18.64 / 18.66 (18.65 [18.64, 18.66], n=10) |
| rome-turbo (queue guard) | 19.23 / 19.23 (19.23 [19.23, 19.23], n=10) | 19.22 / 19.25 (19.22 [19.21, 19.24], n=9, 1 void) | 19.21 / 19.27 (19.22 [19.20, 19.24], n=10) | 19.20 / 19.26 (19.21 [19.18, 19.24], n=9, 1 void) | 9.66 / 9.72 (9.61 [9.53, 9.69], n=10) | 19.23 / 19.23 (19.23 [19.22, 19.23], n=10) |
| hysteria2-bbr (first comparison) | 18.67 [18.66, 18.67] | 18.90 [18.83, 18.97] | 18.49 [18.42, 18.56] | 17.17 [17.07, 17.26] | 9.50 [9.47, 9.54] | 18.67 [18.65, 18.68] |
| hysteria2-brutal (first comparison) | 19.17 [19.14, 19.21] | 19.19 [19.15, 19.22] | 19.15 [19.08, 19.21] | 19.16 [19.08, 19.24] | 9.73 [9.42, 10.03] | 19.26 [19.26, 19.26] |
| rome-turbo before the change | 19.18 [19.15, 19.21] | 19.12 [19.07, 19.18] | 19.10 [19.07, 19.14] | 19.08 [19.02, 19.15] | 9.65 [9.58, 9.72] | 19.23 [19.23, 19.24] |

**Hysteria 2 has not drifted** (n = 5, run with this batch):

| Row | Clean | 10 % loss | First comparison (clean / 10 % loss) |
|---|---|---|---|
| hysteria2-bbr | 18.67 [18.66, 18.68] | 17.25 [17.00, 17.49], n = 4, 1 void | 18.67 / 17.17 |
| hysteria2-brutal | 19.17 [19.10, 19.25] | 19.14 [19.03, 19.25] | 19.17 / 19.16 |

## Round trips per minute under a bulk download (higher is better; an idle 80 ms path gives 750)

| Row | clean 20 Mbit/s 80 ms | bloat 1 s FIFO |
|---|---|---|
| rome-bbr (new default) | 514 / 535 (512 [495, 528], n=10) | 512 / 529 (508 [496, 520], n=10) |
| rome-turbo (queue guard) | 610 / 637 (607 [588, 626], n=10) | 608 / 625 (609 [597, 622], n=8, 2 void) |
| hysteria2-bbr (package A, final) | 509 [500, 518] | 519 [506, 532] |
| hysteria2-brutal (package A, final) | 372 [372, 372] | 152 [149, 154] |
| rome-turbo before the change (package A) | 372 [371, 372] | 149 [148, 149] |

The downloads ran at 18.6 Mbit/s (rome-bbr) and 19.2 Mbit/s (rome-turbo) during these runs.

## Turbo at 100 Mbit/s, 20 ms: goodput, CPU and wire bytes (n = 5, run alone)

One download of 250 MB per run.

| Row | Goodput, Mbit/s | Server CPU, s/GB | Wire bytes down per payload byte | Wire bytes both ways per payload byte | Server peak RSS, MiB |
|---|---|---|---|---|---|
| rome-turbo (queue guard) | 95.4 [95.3, 95.5] | 31.8 [30.0, 33.6] | 1.0401 | 1.0508 [1.0493, 1.0522] | 21.9 |
| hysteria2-brutal | 96.0 [96.0, 96.0] | 28.4 [27.5, 29.3] | 1.1422 | 1.1659 [1.1603, 1.1715] | 31.2 |
| rome-turbo before the change (package E) | 95.9 [95.7, 96.1] | 32.7 [30.4, 35.0] | 1.2196 | 1.2499 [1.2376, 1.2622] | 23.9 |

## Server CPU after the resume buffer change (e035ae1)

A CPU profile of the relay showed what package E's 20 % was. One 200 MiB download at 100 Mbit/s, sampled over the
same 15 s window:

| Relay | CPU in the window | memmove |
|---|---|---|
| Resumable flows, old buffer | 4.18 s | 0.36 s |
| Plain flows, no resumption | 3.37 s | 0.05 s |
| Resumable flows, e035ae1 | 3.69 and 3.88 s (two runs) | 0.05 s |

The extra time with the old buffer went to copying every downlink byte into a slice that kept growing, clearing the
new arrays, and the garbage collector. e035ae1 keeps the bytes in the pooled buffers they were read into.

CPU per GB on this VM drifted by more than 10 % between batches: the same relay measured 32.6 and 28.5 s/GB. Rome
and Hysteria 2 were therefore run alternately, one run each, five times (clean 100 Mbit/s 20 ms path, 250 MB per
run, `cost.test -test.run '^TestCPU$'` with `COST_RUNS=1`):

| Pair | 1 | 2 | 3 | 4 | 5 | Mean [95 % CI] |
|---|---|---|---|---|---|---|
| rome-bbr, server s/GB | 29.76 | 28.88 | 29.40 | 30.28 | 30.44 | 29.75 [28.96, 30.55] |
| hysteria2-bbr, server s/GB | 28.76 | 28.16 | 26.44 | 27.04 | 27.20 | 27.52 [26.37, 28.67] |

- **Paired ratio:** Rome uses 1.082 [1.023, 1.142] of Hysteria 2's CPU per GB: **about 8 % more, down from about
  20 %.**
- **Peak RSS:** Rome's relay 22.6 MiB, Hysteria 2's server 29.0 MiB.
- **Goodput:** 93.8 Mbit/s for both.
- **Where the 8 % goes:** nothing Rome-specific stands out in the profile any more. The resumable pump takes 0.13 s,
  against 0.12 s for the plain copy. What remains is in quic-go and the Go runtime: HTTP/3 framing and the two
  forks' differences. That is not pursued further here.
- **Tried and dropped:** 64 KiB buffers that start a fresh buffer when less than 16 KiB is left, for fewer read
  calls. They measured 27.9 against 28.5 s/GB, within the drift, so the change stays at 32 KiB.

Raw data: `after-improvements/cpu-alternating/` (one file per run) and `cpu-100mbit-bbr-sequential.json`, the
sequential batch: 32.6 against 29.5 s/GB.

Turbo against Brutal, measured the same way after both reviews' fixes (cd69c7b), five alternating pairs:

| Pair | 1 | 2 | 3 | 4 | 5 | Mean [95 % CI] |
|---|---|---|---|---|---|---|
| rome-turbo, server s/GB | 35.16 | 34.28 | 37.32 | 35.32 | 34.52 | 35.32 [33.83, 36.81] |
| hysteria2-brutal, server s/GB | 31.64 | 32.24 | 35.72 | 33.76 | 35.36 | 33.74 [31.49, 36.00] |

- **Paired ratio:** 1.05 [0.99, 1.11], so turbo uses about 5 % more than Brutal, and the interval includes parity.
- **Drift:** this batch ran high overall; Brutal measured 28.4 in package E's batch. Only the ratio compares across
  batches.
- **Wire bytes both ways per payload byte:** turbo 1.051–1.055, Brutal 1.165–1.168.
- **Goodput:** turbo 95.7–95.9 Mbit/s, Brutal 96.0.

Raw data: `after-improvements/cpu-alternating-turbo/`.

## Continuity, cell 4 (package C's cells, new defaults)

| Cell | Row | Finished byte-exact | Longest stall, s | Total time, s |
|---|---|---|---|---|
| 4a: path lost mid-download at 100 Mbit/s, 80 ms (200 MiB) | rome-bbr (carrier Q) | **10 of 10** (was 0 of 10) | 3.17 [3.14, 3.21] | 21.57 [21.44, 21.70] |
| | rome-bbr-t (carrier T) | **10 of 10** (was 0 of 10) | 4.11 [3.90, 4.32] | 23.12 [22.98, 23.26] |
| 4abase: the same download, undisturbed | rome-bbr / rome-bbr-t | 3 of 3 / 3 of 3 | 0.17 / 0.16 | 18.25 / 18.67 |
| 4b: path lost with a slow reader (20 Mbit/s; reads at 2 Mbit/s for 20 s) | rome-bbr (carrier Q) | **10 of 10** (was 0 of 10) | 0.13 [0.10, 0.15] | 33.78 [33.73, 33.84] |
| | rome-bbr-t (carrier T) | **10 of 10** (was 0 of 10) | 0.20 [0.17, 0.23] | 32.56 [32.49, 32.64] |
| 4bbase: the same download, undisturbed | rome-bbr / rome-bbr-t | 3 of 3 / 3 of 3 | 0.14 / 0.20 | 33.74 / 32.54 |

## Method

- **Rows.** `romelab.Rows` at 63ff5a6, with the relay and lab client built from 6a5ce75 (`setup.sh`).
  - `rome-bbr`: no `-rome-quic-cc`, so Rome's default BBRv1. The relay's `-quic-cc` is left at its default,
    NewReno, as the installer leaves it, so connections change sender when they are admitted.
  - `rome-turbo`: asks for the path's rate, as the Brutal row states it.
- **Two queues, then alone.** The first pass ran two queues at once: the Rome downloads in one; RPM, then continuity,
  in the other. That voided every `rome-bbr` run at 3 % loss and up to four runs in turbo's lossy cells, because the
  bridge lagged over 500 µs p99. Those cells were run again alone, as whole cells, and the table uses those runs.
  - The policer cell of `rome-bbr` had 2 void runs in both passes, so the table keeps the first pass.
  - The remaining voids, about one run in ten even alone, are short host stalls: more than 0.1 % of packets were
    over 5 ms late. Package A found the same.
- **The CPU cell** ran alone after both queues: `cost.test -test.run '^TestCPU$'` with
  `COST_ROWS=rome-turbo,hysteria2-brutal`.
- **Raw data** is in `after-improvements/`: every run of every cell, with seeds, commit and binary hashes.
  - `download-two-queues.json`: the first pass.
  - `download-rome-bbr-alone.json` and `download-rome-turbo-alone.json`: the cells run again alone.
  - `download-hysteria2-check.json`: the drift check.
  - `rpm.json`, `cpu-100mbit.json` and `continuity.json`.
- **Binaries** (SHA-256):
  - relay `69c00dd5d87ae70fc168226fae65c2324da84b2073de01ac07d70c3bd1ba40a1`;
  - lab client `0e6e78d46bcfb299b69dc9af5a96098d8969e2470e6dd1fff2562ba051fde881`;
  - Hysteria 2 app/v2.14.0 `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`.

## Caveats

- These are emulated paths on a 4-CPU VM, not a real network. Rome's client is the lab client, not the product
  client.
- The Hysteria 2 rows were not all measured again; the drift check covers two paths at n = 5.
- The turbo controller has not been tested against real wireless jitter. In the fluid model, 8 ms of RTT jitter on a
  20 ms path cost 0.9 % of the line rate. Brutal ignores delay and keeps its full rate there, at its 17 % waste and a
  full queue.
- Server CPU per GB, after e035ae1: BBR about 8 % above Hysteria 2's, turbo about 5 % above Brutal's (see the CPU
  section). Package E's figures (31.8 against 28.4, and 20 % for BBR) were measured before it.
