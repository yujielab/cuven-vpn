# Rome: scope of the `rome` branch

## Copy bar

The owner set this bar in SGT 12/8. The copy is 「全面碾压 Hysteria 2，兼顾速度和轻度隐私保护的私有协议」. The reference is
the better of HY2-bbr and HY2-brutal in each cell. The copy is met when all three hold:

- No cell is significantly behind. That means a paired CI that excludes zero, and a gap of 5 % or more.
- Rome clearly leads in a majority of the cells both run: by 10 % or more, with a CI that excludes zero.
- No new tell is worse than HY2+Salamander.

Source: docs/roadmap/handoff/2026-12-08/COPY-BAR.md.

## Code

- **Protocol:** core/rome. It imports nothing from the module. core/rome/exp holds the switches: the built-in ones, on by
  default (docs/research/rome-builtin.md), and research experiments, off unless named.
- **Client:** core/romeclient. It holds carrier Q (QUIC), carrier T (TCP), the race, resume and UDP.
- **Binding:** core/mobilerome (gomobile).
- **Server:** core/cuventransport/rome_*.go, 8 files inside the shared relay package.
- **Relay flags and lab:** the `-rome*` flags of core/cmd/cuven-wg-relay, core/cmd/cuven-rome-labclient, and
  core/internal/fieldlab/romelab.
- **iOS:** ios/App/RomeLink.swift, RomeLinkCore.swift and Screens/Monitor/RomeSessionRows.swift, with their tests in
  ios/Tests.
- **Specs:** docs/protocol/ROME-v1.md, docs/roadmap/DESIGN20-rome.md, docs/roadmap/ROME-CLIENT.md and
  docs/roadmap/handoff/rome-fieldlab.md.
- **Shared with Solomon** (see CLAUDE.md): chrometls and its persona, netpath, tunnel, core/mobile, and the rest of
  cuventransport.

## Tests

```sh
cd core && go test ./rome/... ./romeclient/... ./mobilerome/... && go test ./cuventransport -run Rome
```

## State at the 2026-12-08 pause

There is no n≥10 measurement yet, so no lead is claimed. A smoke run gave the numbers below: n=1, a clean
20 Mbit/s 80 ms path, on a host that was running other work.

| Cell | Rome | HY2-bbr | HY2-brutal |
|---|---|---|---|
| Cold connect | 268 ms | 394 | 402 |
| Warm connect | 82.6 ms | 163 | 164 |
| Reconnect | 92.6 ms | 174 | 171 |
| Upload | 19.2 Mbit/s | 18.7 | 19.2 |
| H3 in the tunnel | 18.0 Mbit/s | 17.7 | 17.6 |
| RPM, download | 424 | 454 | 372 |
| Client CPU-seconds per GB | 177 | 82 | 78 |

### Risks

- **CPU.** About twice HY2's, not investigated yet.
- **Outage recovery.** In emulation, a 10 s outage takes 1642 ms to recover on Q and 1317 ms on T.
- **Loss.** In simulation at 10 % loss, Rome gets 0.903 of the line; Brutal gets 1.000.
- **Real-time UDP.** Its loss equals the path's. FEC is only designed, not built.

### Where the product client differs from the spec

- No pipelining by default: a cold connect takes 3 RTT, and the spec says 2. `exp:pipeline` gives 2 (emulation).
- Uploads use plain BBRv1.
- After an outage the session stays on carrier T.
- The client no longer drops a received UDP payload when its reader is 64 payloads behind: each UDP socket keeps a
  backlog of up to 512 KiB (2 MiB per session) and drops the oldest beyond it (R20, unit-tested, not lab-measured).
- On a lossy path a slow real-time UDP flow gets a repair behind every packet (`udpfec-sparse`, R21; synthetic-clock
  unit tests only).
- On a lossy path a flight's last packet is sent once more (`tail-repair`, R21, quic-go patch 40): the budget is
  min(2 × the sender's learned loss, 20 %), 0 on a clean path and around a policer hold (unit tests only).
- A cold start that carrier T won goes back to Q once QUIC is shown to work (`cold-return-q`, R21; fake-dialer unit
  tests only).
- Quiet timers are an experiment, off (`quiet`, `quiet-relay`; R21): with them an idle session's supervise loop, uplink
  sampler, carrier T watch and the relay's acknowledger do not wake for ticks without work. Golden tests pin the
  schedule on the wire against the ticker loops. Unit tests only; the saving is not measured.
- Flows on carrier Q are scheduled interactive first on both ends (`sched`, core/rome/sched; R20). In-process
  emulation only: a 256 KiB object beside four bulk flows, about 640 → 210–320 ms. Not lab-measured.
- A new TCP flow's start on carrier Q (its first 1200 B at most) is sent in at most two more packets each way on
  a connection that declared a loss in the last 30 s (`flowcopy`, `flowcopy-relay`, core/rome/flowcopy; R21). Never in 0-RTT, never on a clean path. Unit and
  in-process tests only; the latency gain is Solomon's figure for the same mechanism, not a Rome measurement.

## Archived work

Fetch it with `git fetch origin archive`.

- **R18 Rome track, head 6fbedd7d88.** docs/research/HANDOFF-rome.md has the resume commands. Read it with
  `git show 6fbedd7d88:docs/research/HANDOFF-rome.md`. The four prototypes are
  docs/research/r18-rome-wip/{connect,cc,recovery,udp}.patch; apply them onto b4e17a7b.
- **R16 Rome branches:** r16-hs-rome 19d5e4f4c1, r16-agile-rome 4c52e3d0e2, r16-dns-rome 7b49682e54 and
  r16-shield-rome eceebed461. Their commits are not in main by SHA, though some may have landed as other commits, so
  check before reusing them.

## Next steps, from the handoff

1. **Baseline.** On a quiet host, run n=10 against HY2 on 9 paths ("Resume commands" in HANDOFF-rome.md). No HY2 rows
   are stored for policed, bloated, RPM or real-time UDP. RIVAL-DATA.md allows measuring those.
2. **Prototypes.** Merge them in this order: connect, cc, recovery, udp.
3. **A/B.** Run n=3 per switch, then n≥10 on the winners against the better HY2 row.
