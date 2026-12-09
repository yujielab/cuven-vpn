# Solomon connect 2: warm connect and reconnect, where the milliseconds go (SGT 2026-12-09)

Branch `solomon-connect2`, from `solomon` 6fa38d05. The owner's bar: a lead is ≥ 5 % better with the paired interval
excluding 0, and a tie is not a lead. Rival figures are the archive's (RIVAL-DATA.md). Solomon figures are in-process
unless marked as archive. No lab run was made.

## 1. What each cell measures (core/internal/fieldlab/speed)

- **Warm connect** (`ConnectCells`, the cold run's session): the driver's `connectOnce` on the running tunnel. It
  starts a timer, dials a new TCP connection (through the TUN or SOCKS), writes `GET 1\n` and stops at the first
  response byte. The driver's own process start is outside the timer. Floor: 1 RTT.
- **Reconnect** (`ReconnectCell`): one connect, then 10 s with every packet dropped, then the path returns at `back`.
  From then on a new driver attempt starts every 100 ms, overlapping, each with max(1 s, 4 RTT) to finish. The
  figure is `back` → the first response byte of any attempt. Floor: **driver start + 1 RTT**. Each later attempt
  bounds a lost flight's cost at about +100 ms.
- Both cells are scored by their **mean** with a paired t interval (fieldlab.Compare, copybar). So on lossy paths the
  rare tail runs decide the cell.

## 2. Where the milliseconds go

**Harness, the same for every row.** Every rival's reconnect is its own warm connect plus 9–12 ms: TUIC 81.3 → 93.0,
HY2-bbr 164.3 → 174.0, WireGuard 163.1 → 172.7, and at rtt150 TUIC 152.5 → 161.3. That constant is the driver's start
(`taskset` + `ip netns exec` + the fieldlab binary + its JSON job), timed here at 12–16 ms from spawn to exit.
Solomon has no work in it, so it cannot be cut without redefining the cell.

| Cell, 80 ms RTT | Floor | TUIC | Solomon | Solomon's own work above the floor |
|---|---|---|---|---|
| warm, clean | 80 | 81.28 (+1.3) | 81.73 (+1.7), archive n=10 | ≈ 0.4 ms more than TUIC: tunnel crypto and the netstack |
| reconnect, clean | ≈ 90 (80 + driver) | 93.0 | lab diagnostic 92 (n=1); in-process 82 = 80 + 2 | ≈ 2 ms, at the floor |

## 3. What is physically possible

- **Warm connect, clean, rtt150, rtt300, policed, bloated: tied by physics.** A 5 % lead at 80 ms needs < 77.2 ms,
  under one round trip. The request has to reach the relay and the answer has to come back, and warm already has no
  handshake. So 0-RTT and a resumable session have nothing left to remove: they are what cold connect uses, where
  Solomon already leads (177 vs 225 ms). Both sides are within 2 % of the floor. Under policed and bloated there is
  no competing load in this cell, so it stays at 1 RTT.
- **Reconnect, clean: tied by physics.** ≤ 88 ms against 93 needs less than driver start + 1 RTT ≈ 91. No packet can
  be in place before `back`, because the outage drops everything, and the attempt starts only after the driver's
  start. Solomon is already at the floor (92 vs 93, 1 %).
- **Loss paths (loss1, loss3, loss10): a lead is possible, and the tails decide it.** TUIC's warm flight is about 2
  loss-critical packets (the request, the answer). A loss costs it a PTO: tails of +164 ms (loss10) and +330 ms
  (loss3, 2 of 50 runs). **Solomon was worse before this branch.** Its flight was 3 datagrams each way, about 4
  loss-critical (the CONNECT headers and the app's data leave apart, and so do the 200 and the answer). In process,
  80 ms, n=200 per arm:
  - loss3: tails 27/200, mean 99 ms.
  - loss10: 74/200, mean 135 ms, against TUIC's 98.8 in the archive (n=10).
  So loss10 warm was heading for **behind**.
- **udpblock:** TUIC, HY2 and WireGuard have no runs (UDP), so Solomon's TCP carrier wins by failure.
- **Reconnect on loss paths:** the same flight as warm, behind the cell's 100 ms re-attempts. TUIC: loss3 102.5,
  loss10 101.7 (one +100 ms tail in 10).

## 4. The change: TCP-TERM flow-start copy (quic-go patch 38, under NEG `dup`)

`dup` (LOSSY-E, on by default in 标准 over HTTPS/3, disclosed in README) already sends one spaced copy of the
WireGuard messages that start flows. TCP-TERM streams do not go through WireGuard, so a warm connect had no copy.
Now both sides also send one copy of each CONNECT stream's first 1200 B, 8–15 ms after the first (the same spacing).
The copy leaves in a later packet and is never retransmitted. The first copy's loss recovery is unchanged. The copy
is skipped in three cases:
- the data was already acknowledged;
- the stream was reset;
- the connection sent more than 8 KiB since the first copy (busy: later packets reveal a loss quickly, and the link's
  bytes are not free).

The client sends copies when `Config.FlowDuplication` (or the default) is on. It never sends them on the speculative
opening, so the stealth cell's opening is unchanged. The relay sends them only to sessions granted `dup`. No new NEG
bit and no new relay flag: `-flow-duplication` governs it.

**Paired in-process A/B** (`wg TestWarmLossLab`): arms alternate connect by connect on one tunnel, 80 ms, n=200 per
arm, dup granted in both arms:

| Loss each way | copy | no copy | paired (no copy − copy) |
|---|---|---|---|
| 0 % (n=20) | 84 ms | 84 ms | +0.4 ± 1.1 ms |
| 3 % | 85 ms, tails 1/200 | 99 ms, tails 27/200 | +14.2 ± 5.7 ms (14.3 %) |
| 10 % | 94 ms, tails 10/200 | 135 ms, tails 74/200 | +40.5 ± 11.0 ms (30.1 %) |

**Cost** (`wg TestTermRepeatPageLab`): a 50-object page at 20 Mbit/s, 80 ms RTT, clean, n=10 per arm, paired.
- Without the busy rule: +71 kB (+3.6 %) and +39 ms. That would have taken the capped clean page-load cell outside its
  2 % at-limit band, so the busy rule was added.
- With it: +6.8 ± 3.9 kB (+0.34 %), page time +12 ± 30 ms (within noise).

**Against TUIC** (the archive; not paired in one run):
- loss3: copy 85 against TUIC's pooled ≈ 95 (n=50) and its expected ≈ 93 (2 critical packets, PTO tails).
- loss10: 94 against 98.8 (n=10, 1 tail) and an expected ≈ 113 (19 % tails).

These are expected leads of about 9–17 %. **The caveat:** at the final run's n=10, TUIC has 0–2 tail runs, so the
paired interval will often include 0. A lead is likely in the mean but not provable at n=10. The cell is no longer at
risk of being behind. A larger n for the loss cells would make the lead measurable.

**Tell.** No change to the opening. After it, each new TCP connection adds one or two datagrams per direction, of a
size near the original, 8–15 ms after it. That is the shape README already discloses for `dup`, and README now names
TCP-TERM streams too. 高安全 has no TCP-TERM and never asks for dup, so its exclusions stay.

## 5. Verdict per cell

| Cell | Paths | Verdict |
|---|---|---|
| warm connect | clean, rtt150, rtt300, policed, bloated | physically tied at 1 RTT; capped (secondary: reconnect / lossy warm) |
| warm connect | loss1 | tied: 1 % loss rarely hits a 2–4 packet flight at n=10 |
| warm connect | loss3, loss10 | lead expected (≈ 9–17 %) with the copy; at n=10 the interval may include 0 |
| warm connect | udpblock | lead: the rivals do not run |
| reconnect | clean, rtt150, rtt300 | physically tied at driver start + 1 RTT; Solomon at the floor (92 vs 93) |
| reconnect | loss3, loss10 | the same flight as warm: the copy removes most of the +100 ms re-attempts; lead expected, same n caveat |
