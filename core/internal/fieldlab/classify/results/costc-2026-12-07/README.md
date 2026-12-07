# DESIGN19 COST-C: raw scorecards (unreviewed)

**我们的实验室测量** These are raw numbers from a lab run. They have not been reviewed, so don't copy them into a
README.

**Solomon build: before batch 6.** These figures do not include hs's c349ce5 window and backlog fixes. The Solomon
code is what shape's ef9a7fd carries, and the newest dev commit it contains is ee4d4cad (2026-12-03). Not for the
README. Shape's dry pass after batch 6 shows clean-1500 uploads at 17.0 Mbit/s for Solomon against 18.4–18.7 for
WireGuard, where this build gave 11.4. So the gap to WireGuard measured here belongs to the build before the fix.

- **Runner:** shape's `cuven-fieldlab` (`core/internal/fieldlab/cmd/cuven-fieldlab`) at claude/r16-shape@ef9a7fd,
  built from a clean tree. The scorecards record commit `ef9a7fd6b02a` and their own method text.
- **Machine:** linux/amd64, 4 CPUs (Xeon @ 2.30GHz), kernel 6.18.44, go1.26.11. Nothing else ran alongside.
- **Paths:** 20 Mbit/s each way, 80 ms RTT, a 1 BDP drop-tail queue, on loopback through fieldlab's UDP proxy.
- **Inner TCP:** gVisor CUBIC on both ends.

## Runs

- **A** (`A/`): `-direction both -n 10 -paths clean,blackhole-1400,loss-3`, with these rows:
  - Solomon HTTPS/3 at cover 1 (平衡) with inner MTU 1280 (the reference), 1340 and 1360;
  - Solomon with an MSS clamp of 1240 and of 1200 (inner MTU 1280; `clamp=` sets both gVisor stacks' link MTU);
  - WireGuard at MTU 1280 and 1420.
- **B** (`B/`): `-direction both -n 10 -paths clean`, Solomon MTU 1280 at cover 0, 1 (the reference) and 2.

## Caveats

- The proxy shapes only UDP, so there is no TCP-carrier row. It waits for dns's bridge.
- No capsule share is given. A per-run count of datagrams and capsules needs hs's `Tunnel.Counters()` (hs@5d80f53),
  printed by the client under `-diag`, which marks a run not quotable. That makes it a separate diagnostic pass.
- Inner retransmits (`CUVEN_FIELDLAB_TCPSTATS`) also need `-diag`, so they are left out here.
- Solomon's mtu= accepts only 1280–1360, because wg.Open refuses anything else. 1373 is not runnable.
- About 1 % of runs on the clean path flagged "WireGuard peer handshake: context deadline exceeded" for Solomon
  (2 runs). On the 3 % loss path these cluster on seed 4 across rows.
