# HANDOFF tlab: paused for the weekly quota (2026-12-08)

**State.** Branch claude/r16-tlab. The rig is core/internal/fieldlab/privacy/classcell, build tags `fieldlab advlab tcpterm`.
Traces are in core/internal/fieldlab/results/rivals/classcell-traces/ (SHA256SUMS lists them); AUC tables are in
privacy/classcell/results/2026-12-08-stealth-ab/. Battery: CUMUL, L2 logistic + AdaBoost stumps, stratified 5-fold
out-of-fold AUC, 500-bootstrap 95 % CI. Runtime build: dev 314acd61, which equals r18 stealth's 775c5016 at runtime.

**Stealth A/B (partial: the plain-h3 baseline is n=32 of 100; I killed the recapture by mistake).**
- Whole trace, logistic / stumps: shaped (solomon-trm, defaults), unshaped (SetFullPad and SetWireShaping off) and
  HY2+Salamander all score 1.000 / 1.000 vs plain-h3. Shaped vs unshaped: 0.999 / 0.982 [0.967, 0.994].
- Burst windows, logistic [CI]: shaped 0.902 [0.871, 0.929], unshaped 0.891 [0.857, 0.921],
  HY2 0.994 [0.989, 0.997]. Solomon sits below HY2 on this cell only; stumps are 0.998–1.000 for all three.
- Caveat: plain-h3 from 08b4fe91 vs plain-h3 from 314acd61 scores 1.000 / 0.950 (n=20): the classifier
  separates two builds of plain quic-go (upload 118 → 102 kB). Whole-trace AUC 1.0 here says little by itself.
- Goodput / CPU per trace (median): shaped 13.51 Mbit/s / 6.26 s; unshaped 13.43 / 6.23; HY2 13.27 / 10.76;
  plain-h3 8.69 / 1.36. The last two are n=20 on 08b4fe91, from gp-n20-08b4-sidecars.tar.gz. Goodput is inflated
  for any arm that terminates TCP at the server (time-bounded responses).

**Pending.**
1. Stealth A/B: finish plain-h3 to n=100 on 314acd61 (or r18's newer sha), rerun TestClassify and TestNested, report
   to the lead and r18 stealth (session_01GV2vmLHRvkoYGtJjYsKWA7). Add the timing-shaper arm once r18 sends its switch.
2. Idle tell (lead and r18 efficiency, session_01GV2vmHYsXjLDQKpnuRSkjH): arms plain-h3-idle, solomon-trm-idle,
   solomon-trm-keepers-idle, solomon-trm-hib-idle and hysteria2-salamander-idle. 4 of 40 traces each are captured
   (idle-partial-814fc5f-merge.tar.gz). Needs a local merge with claude/r18-fable-efficiency 814fc5f and the tag
   `hibernate`. Question: is each option more separable than today (TestIdle) vs HY2? Is hibernation's
   reconnect + 0-RTT per burst a new tell?

**Resume** (S = a scratch dir; HY = a Hysteria 2 binary; run as root):
```
git fetch origin claude/r16-tlab && git checkout claude/r16-tlab
cd core && go test -c -tags "fieldlab advlab tcpterm" -o $S/cc.test ./internal/fieldlab/privacy/classcell/
mkdir -p $S/ab && for f in internal/fieldlab/results/rivals/classcell-traces/{solomon-trm*,plain-h3-314acd61*}.tar.gz internal/fieldlab/results/rivals/classcell-traces/hysteria2-salamander-08b4fe91-n100.tar.gz; do tar xzf $f -C $S/ab; done
CLASSCELL_OUT=$S/ab CLASSCELL_ARM=plain-h3 CLASSCELL_N=100 $S/cc.test -test.run 'TestCaptureArm$' -test.v -test.timeout 3h   # resumable: skips 1–32
CLASSCELL_OUT=$S/ab $S/cc.test -test.run 'TestClassify$|TestNested$' -test.v
# idle: git worktree add --detach $S/wt HEAD && (cd $S/wt && git merge 814fc5f); build with tags "... hibernate" as $S/ci.test;
# extract idle-partial into $S/idle; per arm: CLASSCELL_HYSTERIA=$HY CLASSCELL_OUT=$S/idle CLASSCELL_ARM=<arm> CLASSCELL_N=40 $S/ci.test -test.run 'TestCaptureArm$'
CLASSCELL_OUT=$S/idle CLASSCELL_IDLE_ARMS=plain-h3-idle,solomon-trm-idle,solomon-trm-keepers-idle,solomon-trm-hib-idle,hysteria2-salamander-idle CLASSCELL_IDLE_PAIRS=solomon-trm-idle:solomon-trm-keepers-idle,solomon-trm-idle:solomon-trm-hib-idle $S/ci.test -test.run 'TestIdle$' -test.v
```
