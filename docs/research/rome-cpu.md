# Rome client CPU per GB: diagnosis

Session rome-cpu, 2026-12-09 (SGT). The task: find out why the product client used 177 CPU-seconds per GB in the n=1
smoke, against HY2's 82 (bbr) and 78 (brutal). Then separate the TUN layer from Rome, propose a fair cost cell, and fix
the largest Rome-side costs.

## Summary

1. **Rome's protocol is not what costs.** At the smoke's 20 Mbit/s, Rome behind a SOCKS-style forwarder (the shape of
   the HY2 rows) costs the client 18 CPU-s/GB down and 21 up. A plain kernel-TCP forwarder costs 6. Rome's QUIC,
   TLS, HTTP/3 and flow code are therefore about 12 down and 15 up. romeclient's own functions are under 3 % of the
   client's CPU.
2. **The product client pays for a whole device.** That means the TUN packets, the engine and the gVisor netstack.
   With no protocol behind it, that layer alone costs 34 down and 15 up. The product client costs 42 down and 30 up:
   about 2.4× its SOCKS shape down and 1.4× up. That is the smoke's ratio to HY2's SOCKS client (177 / 82 = 2.2).
   Hysteria in TUN mode would pay the same layer.
3. **The lab host's core count inflates it further.** Go's idle Ps spin at each goroutine wakeup. At low rates the
   product path wakes about four goroutines per packet, against about two for a SOCKS client. The product client gets
   36–44 % cheaper per GB going from 4 Ps to 1, and the SOCKS shape changes much less. The iOS build runs on 2 Ps, its performance cores (mobile/gomaxprocs_darwin.go).
   The lab client runs on every core of the host.
4. **Per GB is a low-rate cell.** The same client costs 3 to 4 times more per GB at 20 Mbit/s than at 1 Gbit/s.
   Per-packet wakeups dominate and nothing batches. So the absolute numbers move with the rate, the host's cores and
   its load. The smoke's 177 and 82 are consistent with the in-process ratios, scaled by a busy many-core host.

## Method

core/internal/romecpu is a test-only package and needs no lab.

- **Relay, origin and device.** A child process runs cuventransport's Rome server (NewRomeServer and
  ServeHTTPSRelay), a paced origin, and a gVisor stack (tunneltest.Device). The gVisor stack stands in for the phone's
  kernel and apps.
- **The TUN stand-in.** The device's packets reach the client process over a SOCK_SEQPACKET socket pair, one packet
  per message, as a TUN file descriptor delivers them. The client reads up to 64 per wakeup, as the TUN pump does.
- **The path.** With CUVEN_ROMECPU_RTT_MS, carrier Q goes through a UDP forwarder in the child that delays each
  direction by half the RTT. That forwarder also counts the client's datagrams.
- **The client process** holds only what the lab's client process holds. Its own getrusage over one transfer is the
  measurement.

| Shape | Client process |
|---|---|
| engine | mobile.Engine.StartRome (the product), fed and drained as cuven-romecore-labclient's pumps do |
| tunnel | core/tunnel's netstack over romeclient.Session.Relay(), without the engine |
| floor | core/tunnel's netstack over kernel TCP: the TUN layer with no protocol |
| socks | a kernel TCP forwarder into romeclient.Session.OpenTCP: the shape of cuven-rome-labclient and the HY2 rows |
| socks-floor | a kernel TCP forwarder into kernel TCP: the forwarder alone |

Run it as follows. The numbers below used `taskset -c 0,1`, GOMAXPROCS=2 for the client, CUVEN_ROMECPU_CHILD_CPUS=2,3
for the child, and an 80 ms RTT.

```sh
cd core && go test -c -o romecpu.test ./internal/romecpu
CUVEN_ROMECPU=1 CUVEN_ROMECPU_MB=24 CUVEN_ROMECPU_MBIT=20 CUVEN_ROMECPU_RTT_MS=80 \
  CUVEN_ROMECPU_CHILD_CPUS=2,3 GOMAXPROCS=2 taskset -c 0,1 ./romecpu.test -test.run TestClientCPU -test.v
```

TestCPUPerGB is the older in-process variant. It runs everything in one process, labels the sides with pprof, and
`split.sh` splits a profile by layer. TestModesCarry and TestSplitCarry check that every shape carries its bytes.

The host is a 4-core cloud container. Each number is the mean of n=2 transfers of 24 MiB, unless noted. Run to run,
results spread by ±10 %.

## Numbers

### Client CPU-s/GB at 20 Mbit/s, 80 ms RTT, client on 2 Ps

| Shape | Download | Upload |
|---|---|---|
| socks-floor (forwarder only) | 5.7 | 5.8 |
| socks (Rome, as the HY2 rows run) | 17.7 | 21.1 |
| floor (TUN layer, no protocol) | 33.9 | 15.2 |
| tunnel (netstack + Rome) | 51.8 | 30.5 |
| engine (product client) | 42.2 | 29.5 |

Each shape's Rome cost is the shape minus its floor:

| Shape | Download | Upload |
|---|---|---|
| socks − socks-floor (Rome as protocol only) | 12.0 | 15.3 |
| engine − floor (Rome inside the product) | 8.3 | 14.3 |

### GOMAXPROCS, at 20 Mbit/s and 80 ms RTT

GOMAXPROCS 1 and 2 ran on CPUs 0–1, and GOMAXPROCS 4 on CPUs 0–3, sharing two of them with the child. n=2.

| Client GOMAXPROCS | engine D | engine U | socks D | socks U |
|---|---|---|---|---|
| 1 | 35.9 | 21.8 | 11.4 | 19.0 |
| 2 (an iPhone's performance cores) | 50.5 | 34.1 | 20.9 | 19.7 |
| 4 | 56.3 | 35.5 | 17.4 | 22.5 |

The product path pays more for each extra P than the SOCKS shape does. Each packet wakes the UDP reader, the QUIC run
loop, the flow's reader in the netstack, and the engine's reader. Each of those wakeups can spin an idle P.
A many-core lab host has more idle Ps, so it inflates the product client's number more than HY2's.

### Rate: unpaced against 20 Mbit/s

All 4 Ps, no RTT. The 20 Mbit/s column is n=1.

| Shape | Unpaced (0.5–1 Gbit/s), D / U | 20 Mbit/s, D / U |
|---|---|---|
| engine | 13.2 / 16.8 | 58.3 / 44.1 |
| floor | 10.7 / 11.1 | 38.7 / 19.5 |

At 20 Mbit/s each packet arrives alone, about 2000 per second. Every wakeup, syscall and lock is paid per packet,
where at high rates it is shared by a batch.

### At the efficiency track's rates

HY2 v2.14.0's client measured about 10.3–10.4 CPU-s/GB in wg's cost cell. That cell runs at 80 % of a loopback
flood rate, hundreds of Mbit/s, with GSO off. It is not a 20 Mbit/s number. The rows below use the same client
layout as above (2 pinned CPUs, GOMAXPROCS=2, no added RTT), n=2.

| Shape | 200 Mbit/s, D / U | 400 Mbit/s, D / U |
|---|---|---|
| socks-floor (forwarder only) | 2.8 / 2.8 | 1.2 / 1.4 |
| socks (Rome's protocol) | 7.6 / 9.9 | 6.1 / 7.3 |
| floor (TUN layer, no protocol) | 15.3 / 11.2 | 11.8 / 10.0 |
| tunnel | 23.8 / 21.9 | 17.0 / 15.4 |
| engine (product client) | 21.4 / 19.1 | 17.1 / 16.0 |

- **Rome's protocol** is at or below HY2's SOCKS client at a comparable rate. HY2 had GSO off; Rome ships with GSO,
  and Linux uses it here.
- **The product client** cannot reach 10 by Rome-side changes. The TUN layer alone is 10–15 at these rates, and 34 / 15
  at 20 Mbit/s.

### The product path at 200 Mbit/s

This is from client-process profiles, engine shape, 384 MiB.

Download, of 5.3 s of CPU:

| Part | Share |
|---|---|
| netstack copy loop (copyTCP: the flow's Read, gonet's Write, the TCP sender) | 23 % |
| QUIC receive (recvmmsg) and run loop | 31 % |
| the send queue's ACK sendmsg | 10 % (inflated by the zero RTT; at 80 ms the client sends one datagram per 9.4 received) |
| TUN-side reads and writes | 30 % |
| futex wakeups | 10 % |

Upload: the TUN read loop and Engine.WriteBatch take 36 %. Inside it, gVisor hands each segment to its TCP processor
goroutine, a wakeup with a futex call. quic-go's packing and the send queue's sendmsg take 25 %.

romeclient's flow.Write and the HTTP/3 framing take about 2 %.

Per device packet, the product path hops goroutines at each of these points: the TUN reader, the netstack's TCP
processor, the copy loop, the QUIC run loop, and the send queue. Each hop is a goroutine wakeup that can wake an idle P.
Cutting hops means changing core/tunnel, core/mobile or gVisor's dispatch, which is shared code.

## Where the client's CPU goes

These are client-process profiles: 64 MiB at 20 Mbit/s, 80 ms RTT, GOMAXPROCS=2. Flat time is grouped by layer.

| Layer | socks D | socks U |
|---|---|---|
| syscalls (UDP sendmsg and recvmmsg, the forwarder's TCP) | 39 % | 37 % |
| scheduler, timers, futex wakeups | 32 % | 31 % |
| QUIC (quic-go: packing, frames, ACK handling) | 15 % | 20 % |
| crypto (AES-GCM, header protection) | 8 % | 7 % |
| romeclient and rome | 1.4 % | under 1 % |

In the product, the in-process unpaced profile (engine D, TestCPUPerGB) gives the gVisor netstack 24 % of the
client's time and the scheduler 29 %. The engine and tunnel glue take under 2 %, and the rest is QUIC, crypto and
syscalls, as above.

**So Rome's own client code is not a cost.** Rome's protocol cost is quic-go's per-packet work, the same stack HY2's
client runs. HY2's TLS 1.3 uses the same AES-GCM, and the HTTP/3 DATA framing costs under 1 %.

## What was tried on the Rome side, and dropped

Every candidate was measured with the split harness at 20 Mbit/s, 80 ms RTT and 2 Ps. None gained.

| Candidate | Result | Verdict |
|---|---|---|
| Carrier Q ACK decimation (quic-go patch 28, as Solomon's HTTPS/3 carrier has it) | The fork already acknowledges about 1 in 9.4 downlink packets (2138 up for 20016 down). D 52.1 / 51.1, 47.3 / 49.3, 57.4 / 44.4 (off / on): no effect beyond noise | Dropped; no switch added |
| Uplink pacing floor at 2 ms instead of 1 ms (BBR pacer), so more packets go per sendmsg | socks U 20.1 → 20.9 (n=3 each) | Dropped |
| Packet size | PMTUD reaches 1436 B, the same bound as HY2. Datagrams average about 1290 B in both directions, because packets are partly filled at write boundaries, as in any quic-go client | Nothing Rome-specific |
| Resume buffer copy (keepBuffer.Sent) | One memmove per uplink byte; under 1 % of the client at 20 Mbit/s | Not worth a change |

The fork's quic-go in core/vendor is a tracked copy of core/third_party/quic-go. An experiment on the fork must edit
both, or `go mod vendor` after, or the build does not see it.

## Cutting the TUN layer's cost

### Switch procs=N, kept

This is core/mobile/rome_procs.go, a Rome experiment and off by default. While a Rome backend runs, GOMAXPROCS is N.
The previous value comes back after the last such backend closes. Solomon's paths are touched only while a Rome backend
with the switch runs, including its drain during a protocol switch.

Engine shape, client on 2 pinned CPUs at GOMAXPROCS=2, n=3 alternated pairs, CPU-s/GB:

| Rate | Off, D / U | procs=1, D / U | Change |
|---|---|---|---|
| 20 Mbit/s, 80 ms RTT | 42.5 / 25.6 | 32.1 / 21.6 | −24 % / −16 % |
| 200 Mbit/s | 18.7 / 18.0 | 15.7 / 12.6 | −16 % / −30 % |
| unpaced (n=2) | 12.1 at ~800 Mbit/s / 13.8 at 680 Mbit/s | 9.2 at ~800 / 7.4 at 1040 | faster and cheaper |

For reference, the netstack floor with one P at 20 Mbit/s and 80 ms is 31.7 / 14.0 (n=3). The socks shape with one P
is 12.8 / 17.3.

With procs=1, the product's download sits on the floor, and its upload is about 7.6 above it. Unpaced, one P also gave
more throughput: cross-core wakeups cost more than the second P gains.

The risk is an iPhone's single-core ceiling. The lab's 2-CPU rows cannot show it, so measure it on a device before
it becomes a default.

#### procs=auto (R21), not measured

core/mobile/rome_procs_auto.go is a governor for that ceiling, also a Rome experiment and off by default. The backend
runs on one P. Once a second the governor reads the process's CPU time: at 0.8 of a core or more for 2 s it restores
the P count from before, and at 0.4 or less for 10 s it goes back to one. No two changes are closer than 5 s. On one P
it parks without a timer after a second with no packet from the device, and the next packet starts it again, so an
idle tunnel gets no wake-ups from it. procs=N still decides when it is named.

Status: unit tests only, with an injected clock and CPU meter. The thresholds are the R21 plan's and are not tuned.
Nothing here says the governor keeps procs=1's saving at 20 Mbit/s or reaches the unpinned throughput on a device:
both need the engine-shape rows above with procs=auto and a device run. The process CPU time includes the app
extension's non-Go threads, which the lab client does not have.

### gVisor segments processed inline, dropped

gVisor hands every inbound TCP segment to a processor goroutine. gVisor has no option to process it inline.

- **Processing in queuePacket deadlocks.** The demuxer's read lock is held there, and a closing segment needs the
  write lock.
- **A safe variant was measured.** It queues the endpoint and processes it after InjectInbound returns, on the
  injecting goroutine. This was a temporary vendor patch and is not committed.
- **Result, n=3, 20 Mbit/s, 80 ms, 2 Ps:** D 42.4 → 43.3, U 30.0 → 37.3.
- **Why upload got worse.** Each segment now woke the copy loop on its own and went out as its own QUIC packet: 9 %
  more upload datagrams. The processor's batching was keeping QUIC packets full.

No gVisor fork is needed.

### Not worth a switch

- **Checksums, copies and allocation:** 1–3 % each in the product profiles.
- **TUN syscalls per packet:** an artifact of a TUN without offload. iOS batches packets through packetFlow. The lab's
  wireguard-go TUN coalesces with a virtio-net header where the kernel allows it. The harness's socket pair does
  neither, so its floor overstates the lab's TUN cost.

## The relay on a 20 Mbit/s upload

The lab's ul20 cell measured the relay at 21.8 CPU-s/GB against HY2's server at 18.8. That is n=10, twice, and Rome
was 15–20 % behind both times.

### Reproducing it

core/internal/romecost runs the real hysteria v2.14.0 server and client, built from the pinned tag, against Rome's
relay and client. Each runs in its own process, with 40 ms each way.

- **The default client** writes 16 KiB at a time. The gap was then only 7 %: 19.45 against 18.18, n=3.
- **The product client** writes about one TCP segment (1240 B) per write, which is one HTTP/3 DATA frame.
  ROMECOST_UP_WRITE=1240 reproduces that, and the gap becomes the lab's: 56.5 against 47.4 (+19 %, n=2).

### The cause

With one frame per packet, the relay did this for every received packet:

- parsed one frame header, one locked stream Read per byte, with a few allocations;
- wrote once to the destination.

On the same upload, Rome's relay made 193k write syscalls and HY2's server 101k. HY2 reads the QUIC stream into
32 KiB and writes whatever has arrived.

### The fix: quic-go patch 44 and readahead-relay

`http3.Stream.SetReadAhead` puts a 32 KiB read-ahead buffer under the frame parser and parses headers from memory,
without allocations. A Read that has bytes goes on with every DATA frame already buffered, and never waits for more.

The relay switch rexp:readahead-relay applies it to Rome's carrier Q flows only, so Solomon's streams are untouched.
The bytes on the wire do not change.

Relay CPU-s/GB, ul20 with 1240-byte writes, 40 ms each way:

| Configuration | Relay | HY2 server |
|---|---|---|
| base (n=2) | 56.5 | 47.4 |
| readahead-relay (n=3, against base 52.9) | 50.4 | |
| readahead-relay, ack-every-relay=192, ackdec (n=10 alternated, CI95) | 51.5 ± 2.6 | 47.6 ± 1.5 |

- **Write syscalls** fall from 73k to 38k.
- **No regression,** base → switch, n=3: dl20 25.05 → 25.18, flows10 5.57 → 5.56, dlmax 8.40 → 8.49.

### What is left: +8 %

Rome's uplink now carries about as many packets as HY2's (~63k at this scale). Writing two segments at a time did not
help: 52.4 against 51.2, with more packets.

The remaining difference is batching per wakeup. Each relay Read gets about 2 packets where HY2's gets about 4, so
there are still about twice the destination writes. That depends on how soon each server's reader goroutine runs
after a packet arrives. Closing it would mean delaying reads on purpose, at a latency cost. That is not proposed.

### A bounded read-batching window, tried and dropped

The idea was that after a Read gets less than the buffer, the relay waits up to W µs for more before one
destination write. It was built as `http3.Stream.ReadWait` on patch 44's read-ahead. A timed fill only appended to
the buffer, so a timeout never split a frame header, and a fork test checked that.

ul20, 1240-byte writes, 40 ms each way, alongside ack-every-relay=192 and ackdec. Relay CPU-s/GB, n=3:

| Configuration | Relay CPU-s/GB |
|---|---|
| readahead-relay | 50.9 |
| upbatch-relay = 250 µs | 54.9 |
| upbatch-relay = 500 µs | 57.1 |
| upbatch-relay = 1000 µs | 68.7 |

Read syscalls rose from about 9k to 17k, and write syscalls from 37k to 42k. Each wait arms the stream's read deadline,
and at 20 Mbit/s packets arrive about 0.5 ms apart, so many waits end empty. That costs more than the merged writes
save.

It failed on CPU, so rpm-up and page load were not measured. It is not in the final row, and the code was not
committed.

## The relay's cost is wakeups (rome-relaycost, 12/9)

Measured in core/internal/romecost against the real hysteria v2.14.0 server, built at the pinned commit on the
same host. 40 ms each way, Rome with the final row's switches. The host is noisy, so only paired, interleaved
comparisons are quoted.

### What changed since "What is left"

- **The 2-versus-4 batching is gone.** Under strace on ul20, the two servers make the same syscalls: destination
  writes 9.5k against 9.2k, recvmmsg 17.4k against 16.6k, futex 43k against 44k. Rome sends a third as many
  sendmsg.
- **Bytes and packets don't set the cost.** Writes that fill packets (1400 B: 11 % fewer packets) left relay
  CPU/GB unchanged, 53.4 against 54.0. The profiles of both servers are mostly futex, thread start and sysmon
  wakeups. GC is under 1 %.

### inline-relay and sendinline-relay (quic-go patch 51)

- **rexp:inline-relay** (needs readahead-relay). A carrier Q upload is written to the destination on the QUIC
  connection's goroutine, once per batch of received packets (`http3.Stream.SetDataHook`, `TryRead`), with a
  write that never waits. The flow's uplink goroutine wakes only for a full socket, a split frame header, another
  frame or the stream's end. Destination writes fall below the old count, because a batch is one write.
- **rexp:sendinline-relay.** A batch of at most 2 packets is sent on the connection's goroutine when nothing is
  queued (`Config.InlineSend`); larger GSO batches still go through the send queue.
  - The first version had no size bound. At max download it blocked the connection's goroutine on a full UDP
    socket: twice HY2's futex calls and 16.7 CPU-s where it spent 13.1 without the switch. With the 2-packet bound
    that is gone.

### cexp:rwin

The max-download gap was the client's 2 MiB stream receive window. A single flow then tops out near 160 Mbit/s at
80 ms. With cexp:rwin=6144, Rome reaches 371–396 Mbit/s against HY2's 355–379.

The connection window (16 MiB on carrier Q) still bounds the client's buffering. On flows10 the client's peak is
59.6 MiB against HY2's 79.3.

### The anti-replay cache

The relay's 0-RTT once-cache allocated about 6 MB up front for its bound. It now grows with use.

### Results

Relay CPU-s/GB, paired against HY2, n=5. dl150 is a new optional cell: a download paced at 150 Mbit/s, so that both
servers' peak memory is compared at the same rate.

| Cell | Before | After | HY2 | After vs HY2 |
|---|---|---|---|---|
| ul20 | +6.0 % behind | 51.9 | 55.9 | −7.3 % ± 2.8 % |
| dl20 | −6.4 % | 69.2 | 78.4 | −11.7 % |
| flows10 | −2.9 % | 4.86 | 5.00 | −2.8 % (n.s.) |
| dlmax (rwin) | 9.3 at 160 Mbit/s | 5.93 at ~380 | 5.47 | +8.5 % |
| dl150 peak, MiB | 35.9 | 32.1 | 38.3 | −16.2 % |

The dlmax CPU gap is not closed.

## The fair cost cell

The smoke compared two different things. Rome ran as the product client: a kernel TUN, the engine and gVisor. HY2
ran as a SOCKS5 client over kernel TCP. At 20 Mbit/s the TUN layer (the floor shape) is 80 % of the product's cost
on download and half on upload. Any full-device client pays for it.

Proposal:

1. **Pin the client's CPU budget to a phone's.** Run every client with `env:GOMAXPROCS=2` and pinned to the same two
   cores (taskset). That is what the iOS build runs: mobile/gomaxprocs_darwin.go sets the performance-core count,
   2 on iPhones. Hysteria honours GOMAXPROCS too. romecore.Client.Env passes it through, so no code is needed.
2. **The protocol cell compares like with like.** Compare cuven-rome-labclient (SOCKS5, romeclient's protocol) with
   hysteria's SOCKS5 client. That is the cell the copy bar's "Rome against HY2" claim stands on.
3. **The device cell, if kept, compares two full-device clients.** Run the Rome product client against hysteria in
   TUN mode (its gVisor stack, `tun.stack: gvisor`). Otherwise report it as Rome's product cost, with the floor
   shape's number beside it.
4. **Measure on a quiet host,** and give n and the rate. Per-GB cost at 20 Mbit/s is about 4× the cost at 1 Gbit/s.

I could not run HY2 in this container. Building hysteria from the module proxy was not allowed here, so the
same-host Rome-against-HY2 numbers are the lab's to take. With a hysteria binary, the socks shape's forwarder could be
replaced by hysteria's client in a few lines, as a follow-up.

## Beyond Rome: the TUN layer

These costs are in shared code: core/mobile and core/tunnel. They are listed for the Solomon and Rome leads, not
changed here.

- **Wakeups, not bytes.** The netstack path wakes about four goroutines per packet at low rate. Fewer handoffs would
  pay most, such as the engine reading the netstack's queue on the goroutine that writes the TUN. So would a
  GOMAXPROCS bound on Linux as on iOS.
- **No TUN offload on iOS.** On Linux, the lab's TUN can coalesce segments (virtio-net header, GRO and TSO); the
  iPhone's utun cannot. So a Linux lab may understate the product's per-packet cost.
