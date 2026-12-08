# Handoff: R18 efficiency and mobile (paused SGT 2026-12-08 ~14:10)

Branch `claude/r18-fable-efficiency`, on dev 314acd61. Full write-up: `docs/research/R18-efficiency.md`.
All numbers: one 4-CPU x86 container, loopback or the fieldlab bridge. Nothing is an iPhone reading.

## State

No efficiency technique reaches a large lead over WireGuard. Two lab errors fixed, one product bug found, four
default-off prototypes on the branch. The full h3-down re-run was stopped 17 minutes in: no pass finished, no data.

## Measured

- Client CPU-s/GB, 80 % load, n=6, mean ± 95 % CI: Solomon 8.32±0.85 up / 6.67±1.08 down; WireGuard without
  offloads 3.24±0.40 / 5.42±1.19; Hysteria 2 v2.14.0 10.28±1.52 / 10.43±0.95. At 20 Mbit/s (n=8): Solomon 26.7±3.7
  up, WireGuard 9.7±1.0.
- In-tunnel HTTP/3 download after the harness fix, n=10, DIAGNOSTIC: clean Solomon 14.45 (13.76–15.13), HY2-bbr
  16.90 (16.68–17.13), HY2-brutal 17.59 (17.55–17.63); 10 % loss Solomon 10.36 (7.81–12.91), HY2 0.36. Not
  CPU-bound (halving the rows' cores left Solomon at 14.9 vs 15.0, n=3). Data: `core/internal/fieldlab/results/rivals/h3-down/`.
- Idle wake events/h, ONE 600 s window per arm: Solomon 486; with 闲置时减少心跳 216; with hibernation 0; Hysteria 2
  354; WireGuard 0 (144 with keepalive 25 s).
- Hibernation resume, one packet, loopback, n=10: p50 3 ms.
- Direct send (quic-go Config.DirectSend): a tie, 6.53±0.89 → 6.20±0.55 up (n=6). Dropped.
- Standby-path handover, n=10, OS route move modelled at 5 s: WireGuard 5041 ms, hedge 1600 ms, eager 410 ms (eager
  false-moves 5/5 on a healing 300 ms pause). Handed to r18 robustness; iOS feasibility doubtful.

## Open bugs

1. Product: the first data datagram sent within ~2 ms of a new HTTPS/3 carrier is lost in 2–3 of 30 single-packet
   runs; 30/30 with a 30 ms pause. Cause unknown. Owner: r18 throughput.
2. Solomon collapses to ~0.34 Mbit/s in some 10 %-loss h3 runs (1 of 10 here; the lead saw 2 of 27). Owner: throughput.
3. Harness: `speed.StartBridge` panics (nil Bridge.Close) when `ip` is missing. Not fixed.

## Prototypes (all default off, no gomobile entry)

`wg.EnableStandbyHedge/EnableStandbyEager` (1aacc43), `quic.Config.DirectSend` via `wg.Config.QUICDirectSend`
(a3256a1), `wg.EnableHibernation` (34c2bed). Harness: no-offload WireGuard row (dedb5cb), proxy-bypass fix and tests
(538edd6, 9d8be33), h3-down arms and in-run proof (814fc5f).

## Next 3 steps

1. Run the full h3-down comparison (below), then replace the diagnostic README and the report's §5 table.
2. Fold tlab's idle-tell result (it is running the cell: default, keepers, hibernation, HY2, idle-H3 baseline) into
   §7; only then discuss defaulting 闲置时减少心跳. Hibernation also waits for bug 1.
3. Repeat `TestIdleWakesLab` twice more so the idle table has intervals.

## Resume commands

```
apt-get update && apt-get install -y iproute2            # the bridge needs `ip`
export R18_SCRATCH=<scratch dir>; mkdir -p $R18_SCRATCH/labbin
# hysteria app/v2.14.0, commit c2b181e0: git clone --depth 1 --branch app/v2.14.0 https://github.com/apernet/hysteria
#   && (cd hysteria/app && go build -o $R18_SCRATCH/labbin/hysteria .)
cd core && go test -c -tags "fieldlab advlab" -o $R18_SCRATCH/speedrows.test ./internal/fieldlab/configs/speedrows
R18_SEED_BASE=0x19000000 setsid nohup ../scripts/lab/r18/h3down-full.sh &     # ~15 h, as root, nothing else running
python3 ../scripts/lab/r18/h3down-analyze.py $R18_SCRATCH/full main            # also: bbr, cap, bbrcap
CUVEN_PERF=1 CUVEN_HYSTERIA_BIN=$R18_SCRATCH/labbin/hysteria go test ./wg -run '^TestIdleWakesLab$' -count=1 -v -timeout 40m
CUVEN_PERF=1 CUVEN_PERF_RUNS=30 CUVEN_HIB_SETTLE_MS=0 go test ./wg -run '^TestHibernateResumeLab$/resume-rekey' -count=1 -v   # bug 1
```

The full run: 4 passes × n=5, fresh seed base per pass; rows Solomon 标准 as shipped, Solomon HTTPS/3, HY2-bbr,
HY2-brutal; paths clean, 1/3/10 % at 80 and 200 ms, two Gilbert-Elliott; arms `CUVEN_H3_ORIGIN_BBR=1`,
`CUVEN_H3_CAP1200=1`, both, on clean and 10 %/80 ms.

## Sha

The commit that adds this file; see `git log -1` on the branch.
