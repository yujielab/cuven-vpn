# HANDOFF: R18 Rome track (paused 2026-12-08 ~SGT 14:30)

Branch `claude/r18-fable-rome`; the sha is in the PAUSED line sent to the lead (this commit). Baseline dev 314acd61.

## State
- **Harness: done, smoke-tested only.** `cuven-matrix -rome` runs the PRODUCT Rome client (romecore) next to the
  Hysteria 2 rows in every measure, plus new optional measures `rpm,rpm-up,h3,realtime`; any row can be the reference.
  Commits f5f324c5..1a3bac11; the h3-down proxy-bypass fix (538edd68, 9d8be335) is cherry-picked.
- **Experiment switches: done.** `core/rome/exp`; relay `-rome-exp a,b=1`; client `mobile.SetRomeExperiments` (the lab
  client reads `CUVEN_ROME_EXP`); matrix row key `exp:`/`rexp:`/`cexp:`. All default off (b4e17a7b).
- **Four prototypes: WIP, NOT merged, NOT lab-measured.** Saved as diffs against b4e17a7b in
  `docs/research/r18-rome-wip/{cc,connect,recovery,udp}.patch` (`git apply` each onto b4e17a7b in its own worktree).
- No n≥10 measurement was run. No lead is claimed.

## Numbers so far (none is a result)
- Smoke, n=1, clean 20 Mbit/s 80 ms, 5 s windows, host under other load (`core/internal/fieldlab/results/rome-smoke/`):
  Rome / HY2-bbr / HY2-brutal: up 19.2 / 18.7 / 19.2; cold 268 / 394 / 402 ms; warm 82.6 / 163 / 164 ms;
  reconnect 92.6 / 174 / 171 ms; page p50 1.13 (2nd smoke) / 1.28 / 1.28 s; RPM down 424 / 454 / 372, up 531 / 484 / 373;
  H3-in-tunnel 18.0 / 17.7 / 17.6; client CPU-s/GB 177 / 82 / 78 (Rome about 2× HY2: not investigated, may be the TUN runner).
- connect, in-process emulation, 100 ms RTT, round trips Start→first byte: cold 3.09 → 2.05 with `pipeline`;
  0-RTT + TLS ClientHello 2.05 → 1.03 with `pipeline,early-flows`; plaintext first bytes stay at 2 (replay-safe subset).
- cc, SIMULATED (20 Mbit/s, 80 ms, 1 BDP FIFO, share of line, s 10–30): 10 % loss bbrq 0.903, Rome losstol 0.987,
  losstol+`cc-rttconfirm,cc-lt-probe=64` 0.996 (queue 7 ms), Brutal 1.000 (queue 20 ms); clean bbrq 0.994 → 1.000 with
  `cc-rttconfirm`. Policer: every sender gets the token rate; no policer mode built.
- udp, in-process emulation, n=1: inner QUIC download clean 17.9–18.5; 3 % loss 0.99 (1200 B origin) / 3.60 (PMTUD
  origin); 10 % 0.50 / 1.59. Realtime echo loss 5.6 % / 19.6 % at 3 / 10 %. No FEC code exists yet.

## Open bugs and findings
1. `romeclient/session.go` Start → `attach(ctx,false)`: a new process with kept tickets, inside the resume grace of an
   uncleanly ended session, resumes it and its flow IDs (restarting at 1) get HTTP 400 (`TestStartNewAfterUncleanExit`
   in connect.patch; workaround switch `start-new`). Not yet reported to the lead.
2. The product client contradicts the spec: no pipelining (cold = 3 RTT, spec target 2), 0-RTT carries only the session
   request, uploads use plain BBRv1 not bbrq, and it cannot ask for turbo.
3. Inner UDP payloads over the DATAGRAM room (most packets of an origin that does PMTUD) silently ride the reliable
   capsule stream; suspected drop at the 64-slot `udpQueue` (`romeclient/udp.go:160-165`), unconfirmed.
4. `ParseUDPOpen` rejects unknown flag bits (ends the session): FEC must be negotiated in `ROME_SETTINGS`.
5. losstol's loss probe falsely resets the floor about 9 % of the time at 3 % loss (simulated).
6. cc.patch and recovery.patch BOTH call their fork change "patch 36": renumber one when merging.
7. The cc and udp worktree commits carry the wrong trailer; only the diffs are kept here, so re-commit with the right one.
8. recovery (in-process kernel-path emulation `recoverylab`, n=3, 80 ms): reconnect after a 10 s outage Q 1642 ms →
   83 ms with `recover-keep` (+`recover-probe`,`recover-probe-relay`: 3 s blackout stall 3.3–4.3 s → 3.1 s, no
   reconnection); carrier T 1317 → 546 ms at best. Cost: about 5 small probes/s for ≤15 s under demand. Existing
   suites NOT re-run after the change. Bugs: the early-unheard fallback dials T even when the order is Q-only
   (`romeclient/session.go:126-131`); after any outage the session stays on carrier T.

## Next 3 steps
1. Quiet host, baseline scoreboard n=10: the full command below. This gives the per-cell Rome-vs-HY2 table nobody has.
2. Finish and merge the prototypes in this order: connect (ready for the lab), cc (wire `romecc.New` into
   `rome_cc.go` defaultCC, `-rome-quic-cc losstol`, client `up-cc=`), recovery, then udp (`udpfec` is only designed).
3. n=3 `-quick` A/B per switch, then n≥10 on the winners against the better HY2 row; write `docs/research/R18-rome.md`.

## Resume commands (root, one lab per host, nothing else running)
```sh
scripts/lab/build-rivals.sh /root/lab/bin        # hysteria v2.14.0 etc. (about 5 min)
M=down,up,connect,reconnect,page,cost,rpm,rpm-up,h3,realtime
FIELDLAB_BIN=/root/lab/bin MATRIX_COST=0 scripts/lab/matrix.sh /root/lab/rome-full -n 10 \
  -paths clean,loss1,loss3,loss10,rtt150,rtt300,policed,bloated,udpblock -solomon none \
  -rome "Rome=carrier:auto,ref:1" -rivals hysteria2-bbr,hysteria2-brutal -measures $M -stop-after 100m
# exit 3 = stopped at a checkpoint: rerun the same command. Quick A/B: replace -n 10 by -quick, one path, and add
# rows like "Rome-X=carrier:auto,exp:pipeline,relay:-rome-quic-cc=losstol".
```
Row keys and limits: `scripts/lab/README.md` (Rome section). Rival rows already stored: see the lead's brief
(matrix-final A/B); none exist for policed, bloated, RPM or realtime, so those HY2 cells must be measured here.
