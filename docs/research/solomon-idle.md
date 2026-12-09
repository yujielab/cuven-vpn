# Solomon idle wake-ups, CPU and the resume loss

Session solomon-idle, SGT 2026-12-09. Development measurements, in-process on one 4-CPU container. None is a device
reading, and the final run measures the comparisons (scripts/lab/final-idle.sh and the matrix).

## Idle wake-ups

TestIdleWakesLab, loopback tap, three 600 s windows (n=3), wake events per hour:

| Arm | Wakes/h |
|---|---|
| Solomon, cover 平衡 (default) | 532 (522–552) |
| Solomon, cover off | 480 (468–486) |
| 闲置时减少心跳 (exp:idle-keepers) | 210 (198–222) |
| 闲置时休眠 (exp:idle-hibernate) | 0 |
| Hysteria 2 v2.14.0 | 354 |
| WireGuard, no keepalive / 25 s | 0 / 144 |

The two switches combine: the keepers widen the silences from 30 s of idle, and hibernation closes the carrier at
45 s.

## The tell

tlab's TestIdle on its archived partial traces (idle-partial-814fc5f-merge, **n=4 traces per arm, which is small**),
burst-onset windows, AUC with logistic and stumps:

- keepers vs today: 0.61 / 0.59, close to chance;
- hibernation vs today: 0.92 / 0.93. Hibernation redials per activity burst: 10 long-header records after a silence
  per trace, against Hysteria 2's 16;
- against the plain-h3 baseline every arm is already separable: today 0.90 / 1.00, keepers 0.85 / 0.99, hibernation
  0.99 / 0.99, Hysteria 2 0.98 / 1.00.

The idle-rhythm features need more traces than 4 per arm for 5-fold scoring.

## The first-datagram loss after a resume (fixed, 8d3d6558)

The symptom: on a resumed carrier 2–3 ms old, the first data message was lost, in 1 of 120 resumes idle and 4 of 60
under load. A copy sent 15 ms later was lost too. Temporary prints at each relay hop showed the cause.

1. While hibernated no carrier is up, so the bind gave WireGuard's initiation to the opening scheduler (wg/bind.go).
   The redial sent that copy.
2. The hibernation hold sent a second, byte-identical copy.
3. Both reached wireguard-go together, and both were accepted: its timestamp replay check is not atomic with the
   update. The server answered twice, with two responder indices.
4. The client keyed its data to the first answer, but the server had replaced that answer's keypair with the second.
   So the data, and its repeat, were dropped.

The hold now leaves initiations to the opening scheduler when it coalesces. Result: 0 lost of 120 under the same
load.

Any path that delivers two copies of one initiation concurrently can hit the same wireguard-go race. bind.go's
comment calls a second copy harmless because of WireGuard's timestamp check, which is true only when the two are
processed one after the other. The relay's -handshake-replay forwards an identical initiation that is still
unanswered. Dropping that copy there would close the race for every path.

## CPU

TestPerfCostCell, 20 Mbit/s, 2 pinned CPUs, n=6, client CPU-s per GB, up / down:

| Client | GOMAXPROCS=2 | GOMAXPROCS=1 |
|---|---|---|
| Solomon | 25.3 ± 1.9 / 18.3 ± 4.6 | 22.6 ± 2.7 / 15.2 ± 3.0 |
| Hysteria 2 | 47.9 / 40.5 | 48.5 / 40.9 |
| WireGuard | 11.1 / 9.9 | 10.8 / 8.5 |

The in-process cell limits the whole process, relay included, so the one-P column is only indicative.
CUVEN_R18_PROCS=1 holds one P while the Solomon backend runs (mobile/solomon_procs.go), as Rome's procs does. It
needs a device check before it becomes a default.

The relay's -tcp-termination-readahead (quic-go patch 44 on TCP 加速 uploads, off by default) showed no gain
in-process: 59.7 ± 4.3 off and 65.0 ± 10.4 on (n=4, 20 Mbit/s, CPU-s per GB of the whole process). Without a path
delay, packets arrive one per read and there is nothing to batch. Rome measured its gain at 40 ms each way.
