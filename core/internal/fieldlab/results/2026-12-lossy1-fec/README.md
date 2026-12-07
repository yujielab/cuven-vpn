# LOSSY-1 lab cells (loopback runner, shape's cuven-fieldlab)

Rows: `solomon:fec=0,ref=1` (reference), `solomon:fec=1` (relay offers NEG fec, client LossRepair), `wireguard-1280`
(NoOffloadBind). Bulk goodput in Mbit/s, 20 Mbit/s, 80 ms RTT, 10 s per run, gVisor inner TCP. Built at b5a2954e
(claude/r16-shield-lossy1). 我们的实验室测量.

| path | n | direction | fec=0 | fec=1 | WireGuard-1280 |
|---|---|---|---|---|---|
| 1 % loss | 3 | down | 1.12 (0.80–1.44) | 1.42 (1.05–1.79) | 1.16 (0.64–1.68) |
| 1 % loss | 3 | up | 1.28 (1.06–1.49) | 1.65 (0.99–2.30) | 1.26 (1.05–1.48) |
| 3 % loss | 1 (smoke) | down | 0.41 | 0.71 | 0.37 |
| 3 % loss | 1 (smoke) | up | 0.54 | 0.61 | 0.52 |

Means with 95 % intervals, n = 3. With n < 10 pairs the runner gives no verdict (n/a).

- **fec is active:** level 1 (`FECLevel` 1), 170–430 repairs per run at 1 %; 0 over-budget, 0 capped.
- **Capsule drops:** none in the fec arm (`CapsuleDrops`, `carrier_capsule_dropped`), so with spl dropped beside fec
  no capsule loss appeared on these paths (path MTU 1500).
- **Throughput is capped by congestion control.** The runner marks the path "inner-TCP-limited": WireGuard, with no
  outer congestion control, reaches the same ~1.2 Mbit/s. Solomon's carrier is congestion-controlled QUIC and also
  backs off on random loss.
- **More repairs did not help:** a smoke run with 4× the forced-repair credit (n = 2) had 2× the repairs and no gain,
  so late recovery is not the limit. The simulation's several-fold gains assumed a tunnel paced at the link rate with
  no outer congestion control.
- **What it would take:** gains beyond this need an outer controller that does not treat random loss as congestion
  (the tunnel-CC work, tcc/bb3), not more repair.

## BBRv3 as the outer controller (row parameter `cc=bbr3`)

Lead's check: is repair plus a loss-tolerant outer controller near the link rate? Same cells, BBRv3 installed both ways
before its gate (lab only: `wg.LabInstallBBR3`, the relay's DownlinkSwitch; a one-run check logged the relay's install
with no error and the client's `UplinkCC` InEffect BBRv3). Built from 89aee732 plus the `cc=bbr3` knob; the
scorecards' version stamp reads `5a566e94` because the runner stamped the commit of its working directory, a different
checkout.

| path | n | direction | fec=0, BBRv3 | fec=1, BBRv3 | repair overhead |
|---|---|---|---|---|---|
| 1 % loss | 3 | down | 1.12 (0.68–1.57) | 1.75 (1.11–2.38) | ≈ 12 % (estimated from goodput) |
| 1 % loss | 3 | up | 1.12 (0.87–1.38) | 1.79 (0.81–2.76) | 10 % (9.6–10.5; repairs over data datagrams) |
| 3 % loss | 1 (smoke) | down | 0.51 | 1.68 | — |
| 3 % loss | 1 (smoke) | up | 0.51 | 1.15 | 16.5 % |

- **Still about 1/10 of the 20 Mbit/s link.** With fec off, BBRv3 is no faster than NewReno (1.12 against 1.12 / 1.28),
  so the outer controller was not what held the earlier rows back. The runner marks every cell inner-TCP-limited.
- **The limit is the loss the inner TCP still sees.** Repair recovered about half the path drops (14–39 recovered
  against 33–59 dropped per run). A further 9 per run were resent after a NACK, and those arrive an RTT late. The
  rest reach gVisor CUBIC as loss.
- **fec gains more under BBRv3 than under NewReno:** +56 % / +60 % at 1 %, against +27 % / +29 %, and 3.3× down at 3 %
  (one run).
