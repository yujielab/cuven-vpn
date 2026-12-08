# HANDOFF — r18 fable latency (paused 2026-12-08 ~14:20 SGT for the weekly quota)

Branch `claude/r18-fable-latency`, base dev 314acd61. Lab = matrix harness, 20 Mbit/s 80 ms unless noted; mean [95 % CI].

## State
- Landed on dev by the lead (2e3c95df): 95b3e83 (0-RTT session's TCP-TERM bearer), d185afb (client trmRefused
  fallback), 966b8ef (patch 27 wired: 128 streams, `-tcp-termination-streams`).
- On this branch, NOT landed: 0e4b288 **bug #3 fix** (netstack TIME_WAIT 0; a reused src port → same dst was dropped
  for 60 s; test `tunnel TestTCPSameTupleAfterRemoteClose` fails on 314acd61). Client-side, needs an app build.
- Prototypes, all default off: `wg.SetUplinkQueueCap` / env `CUVEN_UPLINK_QCAP=1` (core/internal/cc/qcap);
  relay `-downlink-queue-cap` (built, unit-tested, NOT lab-measured); `wg.SetTCPTermEarlyWindow` / env
  `CUVEN_TRM_EARLY_WINDOW=1` (n=2 only, no result).
- Lab additions: matrix measures `latup`/`latdown` (speed/latency.go), `CUVEN_FIELDLAB_MAX_LAG_P99` (labelled
  override of the 500 µs bridge bound), `CUVEN_FIELDLAB_SLOW_LOG`, row env `CUVEN_TRM_TRACE=<file>`.

## Measured
- Upload working latency, bloated (1 s FIFO), n=10, lab A host, lag bound not raised
  (results/rivals/bloat-working-latency/): p50 ms / p95 ms / goodput Mbit/s
  - 标准 123.6 / 155.9 / 18.50; **标准-qcap 92.1 / 105.5 / 18.51** (goodput min 16.8 in one run: look at it)
  - TUIC 111.7 / 141.8 / 18.60; HY2-bbr 113.3 / 144.6 / 18.57; HY2-brutal 340.9 / 551.4 / 19.18
  - qcap vs best rival (TUIC): p50 −17.5 %, p95 −25.6 %, goodput −0.5 %. CIs are in the JSON; paired verdict not
    computed yet. p50 is under the owner's 20 % bar; p95 is over it.
  - n=3 on my host (bound raised to 1.5 ms): WG 637, VLESS 996, 高安全 549 ms p50.
- Loss3/loss10/clean/rtt150/policed with qcap: NOT measured (lab A parts B, C not started).
- Policed upload goodput, n=10, lab B (results/rivals/c-policed-bloated/, PARTIAL): 标准 9.47, 标准-qcap 9.45,
  高安全 7.57, HY2-brutal 9.47, HY2-bbr 9.49, TUIC 9.50 of 10. A tie. WG up/down/latdown and bloated not done.
- Page load clean, n=5, my host: 标准 128 streams p50 0.946 s, 16 streams 0.993, TUIC 0.951 (floor ≈ 0.93 s:
  a tie is the ceiling). The 68 s stall (≈1 session in 15) is bug #3; a 45-session confirmation run on the fixed
  build was cut by the pause (no stall seen, no result).
- Cold connect, n=3 (cold sub-track, sha f748861 on `claude/r18-fable-latency-cold`): 标准 270.5, **标准-spec
  177.0 [174.3, 179.6]**, TUIC 225.2 → −21 % vs TUIC. Wiring check only; n=10 on clean/rtt150/loss3 not run;
  full -race suites not yet run there.

## Open bugs / review follow-ups (lead's P2 list, none started)
1. Per-session share of the global TCP-TERM cap (5–6 busy devices can fill 512 streams → others 503/RST). FIRST.
2. Bearer goroutine: on HTTPS3Authorization error call setAuthorization("").
3. Comment at https3_relay.go:1190; 4. tests for early-session paths, trmRefused, error type in
   TestTCPTermConcurrentStreams; 5. validate `-tcp-termination-streams` (0, 16..128; -rome listener is 100);
   6. diagnostics for trmRefused + counter. Base these on dev 2e3c95df.
- qcap unknowns: behaviour over minutes (min-RTT window drift), with random loss, against a competing flow in a
  real queue (unit-tested only), on jittery/aggregating paths. No detectability change is argued (sender-side
  window only), not measured.

## Next 3 steps
1. Lead's P2 item 1 (+2–6) as small commits with tests on dev 2e3c95df.
2. Finish lab A parts B, C and lab B P1–P3; then tune qcap's target (m/8 → m/12?) to pass 20 % on p50 while
   keeping ≥95 % goodput; measure `-downlink-queue-cap` with `latdown`.
3. Cold sub-track: -race suites, n=10 clean/rtt150/loss3, first-flight shape/detectability, then merge here.

## Resume
```
apt-get install -y iproute2 util-linux wireguard-tools libnss3-tools
scripts/lab/build-rivals.sh $HOME/.cache/cuven-fieldlab/bin
cd core && go build -tags 'fieldlab advlab' -o /tmp/cuven-matrix ./internal/fieldlab/cmd/cuven-matrix
export FIELDLAB_BIN=$HOME/.cache/cuven-fieldlab/bin   # add CUVEN_FIELDLAB_MAX_LAG_P99=1500us only if runs void
/tmp/cuven-matrix -out /tmp/B -n 10 -paths clean,loss3,loss10 -measures latup -stop-after 75m \
  -solomon "标准=obf:1,transport:0,cc:0,ref:1;标准-qcap=obf:1,transport:0,env:CUVEN_UPLINK_QCAP=1" \
  -rivals "hysteria2-bbr,hysteria2-brutal"          # lab A part B; part C: -paths rtt150,policed
```
- Lab B resume command and its partial are in results/rivals/c-policed-bloated/ (stderr.log, settings.json).
- Sub-sessions (paused): lab A `claude/r18-fable-latency-lab-a` @9b24c48 (ran 689dd0e); lab B
  `claude/r18-fable-latency-lab-b` @8f194d3; cold `claude/r18-fable-latency-cold` @f748861, row
  `标准-spec=obf:1,transport:0,cc:0,env:CUVEN_SPECULATIVE=1,env:CUVEN_SPECULATIVE_GRANTED=1,relay:-tcp-termination-speculative`.
- Rival rows already measured here must be reused (owner's rule), not re-run.
