# R18 robustness — mobile handover (Wi-Fi → cellular)

**Status: PAUSED (2026-12-08, weekly quota). Nothing below is a lead claim: every lab figure is n = 1–4 per row,
far short of the n ≥ 10 a claim needs. This is a status note, not the write-up.**

## What exists (all default off; branch `claude/r18-fable-robustness`)

| Piece | Where | Switch |
|---|---|---|
| Handover cell: a client with two paths (Wi-Fi 50 Mbit/s 30 ms, cellular 20 Mbit/s 80 ms), break-before-make (`bbm`) and make-before-break (`mbb`: Wi-Fi policed to 2 Mbit/s with 30 % loss for 3 s, then the route moves, then Wi-Fi dies at 5 s); measures `down` (one running download) and `new` (a new connection every 25 ms) | `core/internal/fieldlab/speed/handover.go`, `core/internal/fieldlab/handover`, `cmd/cuven-handover` | lab only |
| Stall yields to a network change | `core/wg/carriers_yield.go` | `wg.EnableStallYield`, lab `CUVEN_STALL_YIELD=1` |
| Offset-ordered stream retransmission (quic-go fork) | `third_party/quic-go/cuven_retransmit.go` | relay `-ordered-retransmit`, client `wg.EnableOrderedRetransmit`, lab `CUVEN_ORDERED_RETRANSMIT=1` |
| Warm standby path: cellular validated ahead as a second QUIC path, early move on persistent loss, return | `core/netpath/warm.go`, `core/wg/carriers_warm.go` | `wg.EnableWarmStandby` (1 on risk, 2 always), lab `CUVEN_WARM_STANDBY` |
| Migration before validation (quic-go fork, RFC 9000 §9.3 with the 3× limit) | `third_party/quic-go/cuven_eager.go`, `core/netpath/eager.go` | relay `-eager-migration`, client `wg.EnableEagerMigration`, lab `CUVEN_EAGER_MIGRATION=1` |

"fix" in the rows below is stall-yield plus ordered retransmission on both ends.

## Two findings in Solomon as shipped (mechanism read in code; lab n small)

1. **A stall report can hold back the OS's network change.** A failed write on the dead Wi-Fi socket kicks the stall
   watchdog; when the supervisor takes that first, `NetworkChanged` waits behind `confirmStall`'s
   max(250 ms, 2·SRTT). *Measured* only as a unit test (`TestStallBeforeNetworkChangeDefault`: ≥ 150 ms on
   loopback; `TestStallYieldsToNetworkChange`: < 200 ms with the switch). In the lab runs I inspected the yield
   counters were zero, so the lab's slow runs were finding 2, not this one: its size in the cell is **not measured**.
2. **After a migration the stream's first bytes are retransmitted last.** If a PTO fires on the relay before it
   learns the client moved, quic-go re-sends the first outstanding packet's frames in the newest packet;
   `MigratedPath` then requeues everything in packet-number order. A TCP-TERM download then delivers nothing for
   about 300 ms more. *Measured*, n = 6 per row, one batch, no CI computed: with fix 6/6 runs resumed in
   170–200 ms; without it runs fall in two groups, ≈ 170–190 ms and ≈ 340–510 ms. *Argued*: in the field the OS
   reports later than the lab's ≈ 10 ms, so the PTO will usually have fired first.

## Partial run1 (n as shown; mean [95 % Student-t interval]; raw: `core/internal/fieldlab/results/r18-robustness-handover/run1/`)

Runs were cut at the pause and some were disturbed by builds on the same host. Intervals at n = 2–4 are wide and
several are meaningless; read these as "what the cell shows so far", nothing more.

`bbm`, `down` — time from T0 to the first inner byte on the new path (ms; 10 000 = none within 10 s) and goodput
over the 10 s after T0 (Mbit/s):

| row | n | resume_ms | goodput |
|---|---|---|---|
| Solomon 标准 | 3 | 247 [119, 374] | 18.5 |
| Solomon 标准+fix | 4 | 220 [147, 294] | 18.5 |
| Solomon 标准+fix+warm (on risk) | 4 | 203 [141, 264] | 18.6 |
| Solomon 标准+fix+warm-always | 4 | 93 [85, 101] | 18.7 |
| Solomon 高安全 | 3 | 530 [342, 718] | 15.1 |
| Solomon 优先TCP | 3 | 720 [−145, 1585] | 12.3 |
| wireguard+bump (keepalive on the path update, as the iOS app does — argued from memory of wireguard-apple, not checked) | 3 | 263 [151, 375] | 17.7 |
| wireguard (no bump) | 3 | 10 000 (3/3 did not resume) | 0.04 |
| hysteria2-bbr, hysteria2-brutal, tuic-v5, vless-reality-vision | 3 each | 10 000 (none resumed) | < 0.1 |

The 标准+fix mean of 220 ms is above the 170–200 ms of the earlier n = 6 batch: at least one run here was slow, and
I have not looked at why (a disturbed run, or a cause the fix does not cover). **Open.**

`bbm`, `new` — first answered new connection after T0 (ms): 标准 176 (n=3), 标准+fix 177 (3), warm-always 93 (2),
高安全 274 (3), 优先TCP 523 (2), wireguard 173 (3), wireguard+bump 172 (3), tuic 201 (2), hysteria2 364–365 (2–3),
vless 456 (2). With traffic flowing every row recovers; the proxies' failure above is the lone running download.

`mbb`, `down` — time from T0 until the transfer is back at ≥ 10 Mbit/s (ms) and goodput over 10 s:

| row | n | recover_ms | goodput |
|---|---|---|---|
| Solomon 标准 | 3 | 3047 [2897, 3196] | 13.1 |
| Solomon 标准+fix | 2 | 3105 | 13.4 |
| Solomon 标准+fix+warm (on risk) | 2 | 445 | 18.0 |
| Solomon 标准+fix+warm-always | 2 | 525 | 18.0 |
| Solomon 高安全 | 3 | 7080 | 5.5 |
| Solomon 优先TCP | 2 | 6635 | 5.1 |
| wireguard | 3 | 9577 | 1.6 |
| wireguard+bump | 1 | 8640 | 3.3 |
| hysteria2-bbr / brutal, tuic-v5, vless | 2–3 | 10 000 | 0.3–0.8 |

(`resume_ms` is not meaningful in `mbb` for a row that moved early; ignore that column in the raw summary.)

## Not measured

- Anything at n ≥ 10, and so every paired comparison against the best rival.
- Migration before validation (`-eager-migration`): unit and loopback tests only.
- The warm standby trigger's false moves: control scenarios `steady1`, `steady3`, `steady10` (steady loss, no
  handover) and `dip` (4 s of bad Wi-Fi, then whole again; checks the return) exist in the cell and were never run.
  Unit tests cover the trigger's arithmetic only (no move at 1, 3, 10 % steady loss at 20 Mbit/s over 10 simulated
  minutes; a trickle at 10 % loss is expected to move — argued, not tested).
- Upload across a handover; 高安全 and 优先TCP with the fixes; the efficiency track's standby hedge (sha 1aacc43) in
  this cell.
- Cost: the standby path's bytes are recorded per run (`SecondBytesAtT0`) but not summarised; battery is argued
  only (warm-always probes cellular every 15 s and is a measurement mode, not a proposal).
- Detectability: no classifier or probe cell was run. Argued only: a standby probe is a migration probe sent early
  (padded 1-RTT packets on a 4-tuple with no handshake); eager migration changes relay behaviour on a
  non-probing packet from a new address.

## Known limits of the cell

- The lab notifies the client ≈ 10 ms after the path dies; iOS is slower by an unknown amount.
- The cell has its own void rule (no bridge stall near an event, none over 25 ms), because this host pauses the
  bridge 5–20 ms about once a second and the bulk cells' rule voided most runs. Void rates per row were not compared.
- Rivals are their Linux binaries with no path notification; what their iOS clients do on a path update is not
  modelled except for wireguard+bump.
- `mbb`'s degraded Wi-Fi (rate cut plus loss) is a model I chose; with loss alone and full capacity, 标准 kept
  ≈ 19 Mbit/s in one n = 1 look, so the early move's gain depends on that model.

## Resume

`run1/resume.sh` (scratch paths: rebuild `cuven-handover` and the relay from the branch head, and the rivals with
`scripts/lab/build-rivals.sh`); the same `-out` continues from `runs.jsonl`. Then the controls and an
eager-migration row with 标准 and wireguard+bump beside them.
