# R18 robustness, udp-throttle: an ISP that polices UDP to 1–2 Mbit/s

Status: work in progress (this file is rewritten as results land). Every claim is labelled **measured** (with n,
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

## 2. Results

(to be filled)
