# R20 client CPU sprint: receive coalescing tried and rejected (SGT 2026-12-15)

Branch `claude/r18-fable-efficiency`, tree of check-rome-solomon b4a30b7f. No code change came out of this sprint.
Development numbers only: core/internal/romecpu `TestClientCPU`, engine shape (the product client), 20 Mbit/s,
80 ms RTT, client on 2 pinned CPUs with GOMAXPROCS=2, one 4-CPU x86 container. Not a lab run, not a device.

## What was tried

The idea: at 20 Mbit/s each datagram arrives alone and wakes a chain of goroutines, so let a running flow's packets
share a wake-up, as a network card's interrupt coalescing does. Two designs in the quic-go fork, both behind a
process-wide setting that was off by default:

1. Wake the connection's run loop from a timer (1 or 3 ms) instead of per packet.
2. In the socket's read loop: while a flow runs and the socket is empty (FIONREAD), sleep the setting and then read
   everything that arrived.

## Result: both cost more CPU, not less

Client CPU-s/GB, download / upload, alternating runs of 24 MiB:

| Design | Off | 1 ms | 3 ms |
|---|---|---|---|
| 1, timer wakes the run loop (n=3) | 35.7, 37.9, 38.4 / 22.8, 26.8, 25.5 | 42.6, 48.2, 45.5 / 25.0, 27.6, 24.6 | 46.9, 51.0, 46.6 / 24.1, 25.4, 25.8 |
| 2, sleep at the socket (n=2) | 40.5, 38.3 / 27.9, 27.8 | 49.1, 44.6 / 25.2, 24.0 | 52.6, 53.6 / 26.0, 26.6 |

Download got 20–35 % worse. Upload did not move beyond noise.

Why, from the client's CPU profile (48 MiB download, off against design 2 at 3 ms): `runtime.futex` went from
0.07 s to 0.23 s and `runtime.findRunnable` to 27 % of the profile. A Go timer wake-up costs more than the poller
wake-up it replaces: the sleeping thread has to be woken through the scheduler, and idle Ps spin for it. Go has no
cheap sub-millisecond sleep, so userspace interrupt coalescing does not pay in this runtime.

## Where the product client's CPU goes (unchanged baseline)

Download, 1.09 s of CPU over a 20 s transfer (5 % of one core at 20 Mbit/s): raw syscalls 27 % (the TUN stand-in's
one write per packet, UDP receive, ACK sends), the netstack's TCP send path 17 %, the QUIC read loop 15 % and run
loop 11 %, TUN-side input 14 %, futex 6 %. No function of core/tunnel, core/mobile or romeclient is above 2 % flat.
This matches docs/research/rome-cpu.md: the cost is per-packet wake-ups and syscalls spread over gVisor, quic-go and
the TUN, with no single hot spot to fix.

## Not done

- ACK decimation with the loss pause (patch 52) on Solomon's clean paths was not turned on. The earlier measurement
  found no CPU gain from decimation on Solomon's carrier and worse goodput at 1–3 % loss; whether the loss pause
  removes that cost needs a lossy-path run, and lab runs are off.
- No Solomon profile was taken in this sprint; the R18 one (docs on this branch's history, R18-efficiency.md §1)
  showed the same shape.

## What is left that could move this cell

- `procs=1` for Rome (core/mobile/rome_procs.go, already on the branch, off): −24 % download / −16 % upload in the
  same harness, measured by the rome-cpu session. It needs a device reading for the single-core ceiling.
- Batching at the source: iOS hands packets in batches through packetFlow, so the lab's one-syscall-per-packet TUN
  overstates the product's cost. A lab TUN with offload would show that without any product change.
