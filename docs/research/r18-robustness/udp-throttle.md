# R18 robustness, udp-throttle: an ISP that polices UDP to 1–2 Mbit/s

Status: PAUSED 2026-12-08 (weekly quota, on the lead's request) with the n=10 queue barely started. Section 2 says
exactly what is measured so far and what is not; section 5 is how to resume. Every claim is labelled **measured** (with n,
interval and setup), **simulated** or **argued**.

## 1. The cell

`core/internal/fieldlab/speed/throttle.go`, run by `core/internal/fieldlab/cmd/cuven-throttle-lab`.

- The matrix's bridge: two network namespaces, userspace netem, 20 Mbit/s each way, 80 ms RTT.
- A token-bucket policer (30 KB bucket, one bucket per direction) drops UDP above 1 or 2 Mbit/s. TCP is never
  touched. It is on before the row's client starts (`start1`, `start2`) or switched on 20 s into the download
  (`mid1`, `mid2`).
- One download per run through the row, counted in 500 ms slots. When its connection ends it is redialled after
  200 ms, so the bytes are what an application that retries gets.
- Figures per run: **recovery** (time from the onset to the first 3 s window at ≥ 80 % of the line rate; 120 s and
  flagged when never), **megabytes** in the 120 s after the onset, **inner TCP survival** (1 when the first
  connection lasted the run) and **moves to TCP** (Solomon's carrier log).
- Control cells run the same job with no policer: clean, 1 % and 3 % random loss, a 1 s FIFO, a 2 Mbit/s line (UDP
  and TCP alike) with the default queue and with a 30 KB queue. A move to TCP there is a false switch.
- Rows: Solomon 标准 (自动 transport, the installer's relay flags, the app's ExperimentalSet, so TCP 加速 is granted),
  Hysteria 2 Brutal and BBR, TUIC v5, WireGuard, VLESS+REALITY+Vision. NaiveProxy: not run (no client binary here).

## 2. Results so far

Raw files: `core/internal/fieldlab/results/r18-robustness-udp-throttle/`. Host: the 4-CPU session container.

### 2.1 Measured at n=10 (one cell only)

| Cell | Row | Recovery | MB in 120 s | Moves to TCP |
|---|---|---|---|---|
| `mid1` (UDP policed to 1 Mbit/s 20 s into the download) | Solomon 标准 as shipped (6d2ce21) | never, 10 of 10 runs | 14.43 [14.41, 14.46] | 0 in 10 runs |

So today's Solomon stays at about 1 Mbit/s for the whole 120 s. **No rival row has run at n=10 yet, and no
prototype row is valid at n=10 yet: there is no lead claim in this document.**

### 2.2 A bug in the shipped detector (measured n=10 + n=1, and read in the code)

With TCP 加速 granted (the 标准 default) the throttle controller never looks. Its windows are armed only by WireGuard
data in `carrierManager.sentFramed`; TCP-TERM's streams (`termConn.Read`/`Write`) bypass it. Evidence: the row
above (0 moves in 120 s, n=10); at a 220 s span the shipped build still never moved, and the same build with
stream reads and writes arming the window (`CUVEN_R18_THROTTLE_ARM=1`) moved to TCP 101 s after the onset and
recovered at 108.5 s (n=1 each, `quick/shipped-vs-arm-220s-n1`). Reported to the coordinator. The fix is
`wg.EnableThrottleStreamArm`, default off.

### 2.3 Quick runs (n=1–2: for choosing an approach, NOT results)

Fast path at f041aff (3 s rule only, no short rule):

| Cell | Recovery (two runs) | MB in 120 s | Inner TCP survived | Moves |
|---|---|---|---|---|
| `mid1`, TCP 加速 on | 7.5 s, 6.5 s | 235.6, 235.8 | 0, 0 | 1, 1 |
| `start1`, TCP 加速 on | 7.0 s, 17.5 s | about 233 (mean) | 0, 0 | 1, 1 |
| `mid1`, TCP 加速 off (`exp:no-tcp-term`) | 9.0 s, 3.0 s | about 233 (mean) | 1, 1 | 1, 1 |
| `start1`, TCP 加速 off | 12.5 s, 12.5 s | about 227 (mean) | 1, 1 | 1, 1 |
| six control cells (clean, 1 % and 3 % loss, 1 s FIFO, 2 Mbit/s line, the same with a 30 KB queue) | n/a | as the path allows | n/a | 0 in 12 runs, 0 signatures in the trace |

What the traces show (`quick/trace-*`, one line per 500 ms sample):

- Under the policer the client sees about 50 % of the relay's packets missing in every slot from the first (the
  relay's BBRv1 download does not back off); 10–35 % without TCP 加速. SRTT stays at the 80 ms minimum.
- The worst control is the 2 Mbit/s line with a 30 KB queue: at most 21 % over any 3 s, never three slots in a row
  at 30 %, and no signature. 3 % random loss peaks at 3.7 % over 3 s; 1 % at 2.1 %.
- The signature fired 2.5–3 s after the onset; data flowed on TCP about 2 s later (the terminated connection
  crawls on the retired QUIC connection for `retireDelay` before the device reconnects), then ramped in about 1 s.
- After the move Solomon carries about 16.9 Mbit/s on the TCP carrier with dips, against VLESS's 19.3 Mbit/s in
  the smoke run (n=1). That is close to the 80 % bar (16 Mbit/s), which is why one `start1` run took 17.5 s to
  "recover". The TCP carrier's goodput, not the detection, is then the gap to VLESS.

### 2.4 A failed variant (measured n=10, kept as a negative result)

At 3d11b09 the fast path also reset TCP 加速's connections at the move, to save those 2 s. On `mid1` at n=10 every
run moved to TCP at +2 s after the onset and then carried nothing: 0.18 MB [0.17, 0.19] in 120 s, the A/B saw an
idle TCP and returned to QUIC 6 s later, and no inner TCP carried data again on either carrier
(`n10/mid1/Solomon_fast-with-reset-3d11b09-FAILED.json`). The reset is removed in the current code; its cause is
not found. **The current code (the 3 s rule, the new 1.5 s rule, a 2 s dwell, no reset) has passed its unit tests
but has not run in the lab at all.**

## 3. The prototype

`core/wg/throttle_fast.go` (the file comment is the design), switches `wg.EnableThrottleStreamArm` and
`wg.EnableFastThrottle`, both default off; lab rows use `env:CUVEN_R18_THROTTLE_ARM=1` or
`env:CUVEN_R18_THROTTLE_FAST=1`. No wire change, no relay change, no NEG position used. Not yet wired to the
app's 实验性功能 list (`mobile/experimental_*.go`).

- Signature: over 500 ms samples of the QUIC connection's counters, either ≥ 30 % loss in each of the last three
  slots, or ≥ 8 % over 3 s with every second of it ≥ 2 %; both only while SRTT is not inflated.
- Action: the controller's own TCP A/B, after a 2 s dwell, 6 s long, no source-port step. TCP stays only if it
  carried 1.5 times QUIC's rate; verdicts, the one-A/B-per-5-min limit and the arbiter are unchanged.
- Cost (argued): one counter read per 500 ms while traffic flows, none while idle; no extra bytes.
- Tell (argued): nothing new in kind. The A/B's TCP connection to the relay during a QUIC session is what today's
  controller already opens; it now opens seconds, not minutes, after a throttle starts. Not measured with the
  advlab classifiers.

## 4. Open and known weak points

- Every prototype number above is n ≤ 2. The n=10 rows for the prototype, VLESS, the four UDP rivals and the
  controls are not run.
- With TCP 加速 on, the running inner TCP connection does not survive the move (0 of 4 quick runs); with it off it
  does (4 of 4). TCP-TERM streams live on one carrier connection by design.
- The signature leans on the relay's loss-tolerant download controller. A relay sending with NewReno would show a
  few percent under a policer and only the slow path would catch it (not measured).
- A shaper that queues instead of dropping is excluded on purpose (the RTT rule); the slow path remains for it.
- Field: bursty wireless loss could reach 30 % for 1.5 s. The cost is then one 6 s A/B per 5 min, which resets
  TCP 加速 connections twice. Not measured (the lab's controls are Bernoulli loss only).
- Harness bug seen on the way: `speed.StartBridge` panics (nil `b.Close()`) when `ip` is missing; not fixed.

## 5. Resume

`core/internal/fieldlab/results/r18-robustness-udp-throttle/queue.sh` is the n=10 queue (it expects the binaries
and paths of the session that wrote it; rebuild `cuven-throttle-lab` and the relay with `-tags fieldlab` at the
current sha and adjust `S`). Rows already saved are skipped. First validate the current fast path with
`-cells mid1,start1 -n 2` before spending the queue on it.
