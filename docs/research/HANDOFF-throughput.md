# HANDOFF: R18 throughput track (paused SGT 2026-12-08, by the owner's decision)

Branch `claude/r18-fable-throughput`, on dev 314acd61. Every prototype is OFF by default (lab switches read from the
environment); no default changed. Raw data: `core/internal/fieldlab/results/r18-throughput/` (`quick-and-n10.txt`,
`quick-lowqueue-sweep.txt`, one directory of scorecards per run; `n-rpm-bloated-PARTIAL/` is PARTIAL).
Lab: fieldlab speed bridge (2 netns, userspace netem), 20 Mbit/s 80 ms unless said, 4 CPUs, rivals from versions.txt
(Hysteria 2 v2.14.0, TUIC v5 in sing-box 1.14.7, wireguard-go). "quick" = n=3, 10 s windows, 5 s outage. All figures
below are MEASURED in that lab; nothing is field data.

## Candidates
1. **Outage exit** (`CUVEN_QUIC_OUTAGE_EXIT=N`; quic-go fork `internal/ackhandler/cuven_outage_exit.go`, unit-tested).
   A 1-RTT packet arriving during PTO backoff sends one probe at once; N > 0 caps the 1-RTT PTO at N ms.
   Cause it fixes: after a blackout the window is full of swallowed packets, so each end can send only at its
   backed-off PTO (in the matrix reconnect cell the relay: inflight 50.7 KB ≥ cwnd 49.9 KB, ptoCount 4).
   - Running download, 5 s outage, path back → first new byte (n=3): 标准 4609 ms; +kick 2386; **+kick+cap 1 s 157**;
     HY2-bbr 3179, HY2-brutal 1099, TUIC 3857, WireGuard 1018. Goodput in the next 5 s: 0.9 / 9.4 / **17.6** vs
     6.1 / 14.6 / 3.6 / 15.0 Mbit/s. Upload goodput after: 10.0 → 17.5 (best rival 15.4).
   - Matrix reconnect cell (5 s, n=3): 1073 → 148 (kick) / 121 ms (kick+cap); HY2 174, TUIC 93.
   - **Tell:** a constant ~1 s probe spacing on a dead path instead of exponential backoff; a censor that blackholes
     a flow for a few seconds can read it. Not measured. To measure: advlab loss-response harness with a 100 %
     LossWindow, probe-interval sequence vs stock quic-go and Chrome. Untested mitigations: cap 2 s, jittered cap.
   - Field: both ends must run it (relay and client); real outages must look like the lab's (both directions cut).
2. **Low-queue BBRv1** (`CUVEN_R18_BBR_LQ=drain=1`; the port's own QUICHE switch drain_to_target).
   - Working latency under load, RPM (higher is better; ceiling 750): bloated, upload, **n=10**: 标准 519.8
     [495–533], **LQ 704.2 [690–709]**, HY2-bbr 534.8 [480–581] (PARTIAL: other rows and download not run at n=10).
     Quick n=3: bloated down 705 vs 498; clean up/down 704/702 vs 527/541; TUIC 535–545, HY2-brutal 164–219, WG 111.
   - Goodput unchanged (n=3, up/down): clean, loss3, loss10, policed, rtt300 all within run-to-run spread.
   - **CUBIC-fairness trade** (one direct kernel cubic flow on the same bottleneck, n=3): on a 1-BDP buffer LQ takes
     48 % (9.2 Mbit/s) where 标准 takes 91 % (17.1), HY2-bbr 85 %, TUIC 68–89 %. On the 1 s FIFO: 18–20 % vs 21–22 %
     (HY2 15 %, TUIC 21 %). Fairer, but half the speed when sharing a shallow buffer. `drainmax=K` (bounded drain)
     is built and NOT yet measured.
3. **Existing leads re-measured, no new code** (n=3): 30 % loss upload 16.2 vs HY2-bbr 1.8, TUIC 2.9 (Brutal 16.8);
   20 % loss upload 18.3 vs 11.6 / 13.5 (Brutal 18.6). GE bursts (mean 4, ~1.9 %): real-time UDP app loss 0 % vs HY2
   3.6–3.8 %, H3 9.8 vs 2.4 Mbit/s. Long bursts (mean 20 at 80 %): 6.7 % vs 17–26 %, H3 5.5 vs 1.7. Jitter
   (p95 − min) is NOT a lead: 89 / 359 ms vs Brutal 0.6 ms (repair and resend arrive late).
   Also: connect warm 82 ms = TUIC, HY2 165; page p50 clean 1.14 s vs TUIC 1.12, HY2 1.28.

## Behind cells
4. **Download at heavy loss:** 20 % 13.2 vs Brutal 19.0; 30 % 1.9 vs 17.1 (n=3). Cause: the client's bb1 request
   overrides the relay's `-trm-cc losstol` default (client Stats: TunnelCCDownload = bbr1), so the downlink is plain
   BBRv1 while the uplink (losstol) ties Brutal. Lab knob `CUVEN_R18_DOWN_LOSSTOL=1` (relay) built, NOT measured.
5. **Page load at 300 ms RTT:** p50 2.83 s vs TUIC 1.56, HY2 2.16 (n=3; at 80 ms a tie). One cause found by reading:
   a trm stream keeps the advertised 64 KiB receive window until the client reads the 200, so an object > 64 KiB
   waits one more round trip. `CUVEN_R18_PRERAISE=1` (client) grants the window with the request (no transport
   parameter changes); built, NOT measured. It explains about 1 of the ~4 extra round trips; the rest is open.

## Dead ends and corrections
- Clean H3 (15.0 vs HY2 19.2, WG 18.4): relay datagram bypass, CoDel target 50 %, gentle PROBE_RTT, fullpad off,
  FEC off: none moves it alone. Three coupled causes: relay CoDel drops 2–5 inner packets per run with zero path
  loss; fullpad (1449 wire B per 1256 B inner packet) and inner QUIC held to 1203 B by MTU 1280; FEC stepping up on
  congestion loss on a clean path (levels 1–4, up to 1735 wire B per packet; the "2–7 MB of repairs" item). All off
  together: 16.3. The rest is per-packet bytes: a tie at best, no lead.
- "~500 ms bufferbloat under upload" was a unit mix-up: the cell is RPM. 标准 517 ≈ HY2-bbr 530 ≈ TUIC 535.
  The weak row is 高安全 (115 RPM, like WireGuard 111).
- Kick alone (no PTO cap) leaves the download stall at 0.8–4.2 s: whichever end's PTO fires first decides.

## Resume
```sh
S=<scratch>; cd core
go build -tags 'fieldlab advlab tcpterm' -o $S/bin/cuven-matrix ./internal/fieldlab/cmd/cuven-matrix   # rivals: scripts/lab/build-rivals.sh
STD='标准=obf:1,transport:0,cc:0,ref:1'; LQ='LQ1-drain=obf:1,transport:0,cc:0,env:CUVEN_R18_BBR_LQ=drain=1'
N="$S/bin/cuven-matrix -n 10 -maxruns 16 -window 10s -outage 10s -pages 5 -bin $HOME/.cache/cuven-fieldlab/bin"
Q="$S/bin/cuven-matrix -quick -bin $HOME/.cache/cuven-fieldlab/bin"
$N -out $S/n-rpm-bloated -paths bloated -measures rpmup,rpm -solomon "$STD;$LQ" -rivals hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard
$N -out $S/n-rpm-clean -paths clean -measures rpmup,rpm -solomon "$STD;$LQ" -rivals hysteria2-bbr,tuic-v5
$N -out $S/n-resume -paths clean -measures resume,reconnect -rivals hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard -solomon \
  "$STD;标准+kick=obf:1,transport:0,cc:0,env:CUVEN_QUIC_OUTAGE_EXIT=0;标准+kick+cap1s=obf:1,transport:0,cc:0,env:CUVEN_QUIC_OUTAGE_EXIT=1000;标准+kick+cap2s=obf:1,transport:0,cc:0,env:CUVEN_QUIC_OUTAGE_EXIT=2000"
$Q -out $S/hs -paths bloated -measures rpmup,rpm,up,down -rivals "" -solomon "高安全=obf:1,transport:0,hs:1,ref:1;高安全+cc3+LQ=obf:1,transport:0,hs:1,cc:3,env:CUVEN_R18_BBR_LQ=drain=1"
$Q -out $S/d-share -paths clean -measures share -rivals "" -solomon "$STD;D2=obf:1,transport:0,cc:0,env:CUVEN_R18_BBR_LQ=drain=1+drainmax=2"
$Q -out $S/dl-20 -paths loss20 -measures down -rivals hysteria2-brutal -solomon "$STD;DL=obf:1,transport:0,cc:0,env:CUVEN_R18_DOWN_LOSSTOL=1"
$Q -out $S/pr -paths rtt300 -measures page -rivals tuic-v5 -solomon "$STD;PR=obf:1,transport:0,cc:0,env:CUVEN_R18_PRERAISE=1"
```
Research measures (`resume`, `share`, `rpm`, `rpmup`, `udprt`, `h3`) and paths (`loss20`, `loss30`, `ge`, `geheavy`)
run only when named. The fork is vendored: copy any change under `third_party/quic-go` to `vendor/` too.
Then: `docs/research/R18-throughput.md` (the final report) is not written yet.
