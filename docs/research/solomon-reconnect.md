# Solomon: recovery after an outage (reconnect track, 2026-12-09)

Branch `solomon-reconnect`. Every switch is off by default. All figures come from in-process emulations, not the lab.

## Cause

In the matrix reconnect cell Solomon took 1052 ms, against TUIC's 93. The cause is the relay's downstream cover.

- During the outage the cover keeps going. In process it sends about 20 full-size packets in the first 300 ms, until
  the congestion window is full of lost packets.
- Once the path returns, the relay can send nothing more until a probe is acknowledged, and quic-go's doubled probe
  timer is seconds away by then.
- Without cover the same emulation already gives 82 ms.

A download caught in a blackout has the same problem: its own data fills the window.

## Switches

| Switch | Side | What it does |
|---|---|---|
| `relay:-cover-pause-silent` | relay | A Solomon session's cover pauses in two cases: the bytes sent since the client was last heard reach half the congestion window, or nothing is heard for max(3·SRTT, 500 ms). The cover resumes with the next packet from the client. |
| `relay:-quic-probe-ceiling=200` | relay | quic-go patch 37 (ProbeCeiling plus the kick) with patch 45's jitter (each interval drawn from 150–250 ms), armed only on authorized Solomon CONNECT-UDP connections, for at most 15 s per run of probes. |
| `env:CUVEN_QUIC_PROBE_CEILING=200` | client | The same for the client's HTTPS/3 carrier, armed only from an inner packet sent until 5 s after the last one (Rome's demand rule). An idle tunnel keeps quic-go's doubling. The app's experiment is outage-recover. |
| `env:CUVEN_STALL_TCP_LEG=1` | client | A QUIC stall's pre-dial dials the same relay's TCP carrier too. The bound is unchanged: one speculative TCP connection per network per 60 s. The app's experiment is block-switch, which also turns on the fast stall. |
| `env:CUVEN_TERM_WATCH=1` | client | A TCP-TERM connection's sends arm the stall watchdog (ported from the archived ipblock prototype's EnableTermWatch). Without it, shipped 标准 carries new TCP connections on TCP-TERM streams that the watchdog never sees, so a UDP block goes unnoticed until WireGuard's own timers fire. The app's block-switch also turns it on. |
| `env:CUVEN_FAST_STALL=1` | client | The robustness track's existing 500 ms stall floor, now reachable from the lab and the app. |

## Figures

The reconnect and blackout figures come from `wg TestOutageLab`: loopback, an 80 ms RTT path, the relay granting cover
(MaxCoverLevel 2) and the client at Balanced. The UDP-block figures come from `wg TestBlockLab`.

### Reconnect after a 10 s outage

The figure is the time from the path's return to the first answer.

| Row | ms | n |
|---|---|---|
| Today | mean 1602, from 534 to 2091 (1040 in an earlier n=3) | 5 |
| cover-pause-silent | 82 at every run | 5 |
| cover-pause-silent + 200 ms ceiling, both ends | 82–83 | 5 |
| cover-pause-silent + jittered 200 ms ceiling with the client's demand gate | 82 at every run | 5 |
| 200 ms ceiling, both ends | 82 | 3 |
| 1 s ceiling, both ends | 82, 84 and 164 | 3 |
| Kick only, no ceiling (dropped) | 164, which is 2 RTT | 3 |

The best rival is TUIC at 93 ms. The limit is 1 RTT (80 ms) plus the forwarder's delay.

### Stall after a 3 s blackout in a download

The figure is the longest gap beyond the blackout itself.

| Row | ms | n |
|---|---|---|
| Today | 786 | 3 |
| 200 ms ceiling | 65 | 3 |
| 200 ms ceiling + cover-pause | 67 | 3 |
| Jittered 200 ms ceiling + demand gate + cover-pause | mean 141 (43–192) | 5 |
| 1 s ceiling | 523 | 3 |
| Kick only + cover-pause | 675 | 3 |

### Running tunnel whose network starts dropping UDP

The figure is the time to the next answer on the same relay's TCP carrier, over an 80 ms path on both legs.

| Row | ms | n |
|---|---|---|
| Today | 2841 | 5 |
| stall-tcp-leg | 1791 | 5 |
| stall-tcp-leg + fast stall | 1165 | 5 |

In the lab (the `block` measure, path clean, n=1 each, a diagnostic and not a result), today's 标准 took 30 s+, 22.7 s,
21.1 s and 25.1 s; the trace showed no stall until 19 s after the block. With stall-tcp-leg, fast stall and term-watch it
took 1374 ms: stall +0.76 s, confirmed +1.01 s, TCP installed +1.18 s.

The lab harness bug found on the way is fixed in the same branch. The lab client read these env switches before
`mobile.ExperimentalSet`, which then turned them off again, because outage-recover and block-switch drive the same
switches. That also applied to `CUVEN_QUIC_PROBE_CEILING`.

The rival's urltest takes about 97 s. The scoreboard's "≈0.4 s" for today is not what this emulation measures. Here
the stall is found at +1.3 s, the confirming probe ends at +1.55 s, and the migration attempt ends at +1.85 s. Today
the TCP leg is then dialled only after the QUIC-first race's head start.

## The tell: packets sent into a 10 s outage

| Row | Client | Relay |
|---|---|---|
| Today | 9–42 packets, doubling gaps | 30–54 packets: a cover burst, then doubling probe pairs |
| cover-pause-silent | unchanged | 21–27 packets: a shorter burst, then stock doubling |
| 200 ms ceiling | one packet every 200 ms for up to 15 s, about 50 in 10 s | 53–92 packets, about 50 of them probes |
| Jittered ceiling + demand gate + cover-pause | 12–41: gaps of 150–250 ms while inner data crossed in the last 5 s, then doubling | 53–66: gaps of 150–250 ms for the 15 s window |

HY2, TUIC and plain H3 are stock quic-go or quinn clients with doubling probe timers, so their counts should match the
"Today" client column. That is inferred: the HY2 binary was not available in this container to run under the same
emulated outage.

cover-pause-silent adds nothing to the wire. With the ceiling, a censor who blackholes a flow sees a dense series of probes. The jitter
removes its fixed period, but not its rate.

## Recommended final row

These are the switches for the final row:

```
relay:-cover-pause-silent,relay:-quic-probe-ceiling=200,env:CUVEN_QUIC_PROBE_CEILING=200,env:CUVEN_STALL_TCP_LEG=1,env:CUVEN_FAST_STALL=1,env:CUVEN_TERM_WATCH=1
```

If the ceiling's tell is not acceptable, drop the two ceiling switches. Reconnect stays at 82 ms, but a download caught
in a blackout keeps its ~0.8 s stall.

## Not done

- No lab run.
- Field outages may not cut both directions as the emulation does.
- The fast stall may raise false stalls on jittery cellular paths, as the robustness track noted.

## Relay restart on the same UDP port (2026-12-13)

A reconnect could finish its QUIC handshake with the old relay after HTTP/3 had stopped accepting requests.
The client then waited up to five seconds for SETTINGS. The shared relay now closes the QUIC listener first,
which stops new handshakes before HTTP/3 closes active connections. This requires no client timeout change.
`TestHTTPS3ShutdownStopsNewHandshakes` holds a handler open during shutdown to reproduce the overlap.

The restart cases measure time from starting the replacement relay to the first inner packet received by the
WireGuard server. The client can redial throughout shutdown and rebinding. Each row below covers 50 Linux
loopback runs. The rekey case expires the WireGuard keypairs at restart.

| Restart case | Relay | p50 ms | p95 ms | max ms | >2 s |
|---|---|---:|---:|---:|---:|
| Existing keys | Before | 11 | 17 | 5011 | 1 |
| Existing keys | Listener closed first | 11 | 41 | 204 | 0 |
| Rekey | Before | 4 | 5007 | 5018 | 4 |
| Rekey | Listener closed first | 42 | 209 | 225 | 0 |

The five-second stalls disappeared in this sample. The median with rekey and the p95 with existing keys
increased. Scheduling and the time to rebind the port affect these local timings. Field recovery remains unmeasured.

Run from `core` with the same test harness for both relay versions.

```sh
CUVEN_PERF=1 CUVEN_PERF_RUNS=50 CUVEN_RECONNECT_CASES=restart,restart-rekey \
  go test ./wg -count=1 -run '^TestReconnectSpeedLab$' -v
```
