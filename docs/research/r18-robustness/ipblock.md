# R18 robustness · sub-track ipblock: recovery from a blocked relay address

Status: **PARTIAL — paused 2026-12-08 on the lead's instruction** (see "Status at the pause" at the end). Every figure below is labelled **measured** (lab, with n and the 95 % interval),
**simulated**, or **argued**. Nothing here changes a default: the prototype is behind switches that are off.

Branch `claude/r18-fable-robustness`. Raw runs: `core/internal/fieldlab/results/r18-robustness-ipblock/`.

## 1. What was asked

Dual-transport failover (QUIC → TCP on one relay address) is a measured lead, but it ends when the relay address
itself is blocked. Build a lab cell for that and measure, for Solomon with hopping switched on against every rival:
time to recover, bytes carried in the 60 s after the block, and whether a running inner TCP connection survives, in
four cells: (a) address:port block, (b) whole-address block with a second address, (c) UDP-only block, (d) block
before connect.

## 2. The lab cell

`core/internal/fieldlab/speed/ipblock.go`, `core/internal/fieldlab/cmd/cuven-ipblock`, run by
`core/internal/fieldlab/results/r18-robustness-ipblock/run.sh`.

- Path: the matrix's clean class, 20 Mbit/s each way, 80 ms RTT, two namespaces and the userspace bridge.
- The server namespace has two addresses, 10.201.0.2 and 10.201.0.3. `relay.fieldlab.test` resolves to both in both
  namespaces. A UDP port range 20000–20099 can be redirected to :443 (iptables REDIRECT, the rule Hysteria 2's
  documentation gives for port hopping and the one `-hop-ports` expects).
- The censor is a bridge filter installed mid-transfer. It drops matching packets in both directions and sends
  nothing back:
  - **port**: TCP and UDP to the address and port the client's latest packet went to;
  - **addr**: everything to 10.201.0.2 (10.201.0.3 stays reachable);
  - **udp**: UDP to both addresses (TCP passes);
  - **cold**: as addr, but in force before the client starts.
- The driver runs in the client namespace. One inner TCP download (inner CUBIC) starts 8 s before the block and
  runs through it; a stream that dies is reopened 250 ms later, as a user's retry would. From the block on, a new
  inner connection is attempted every 100 ms (then every 500 ms once one has answered).
- Figures per run:
  - **recovery**: the block to the first response byte of an inner connection begun after it (cold: client launch
    to the first response byte);
  - **longest stall**: the longest silence of download bytes in the 60 s after the block, 100 ms resolution;
  - **MB**: download bytes in those 60 s (150 MB is the line rate);
  - **survived**: the download that was running at the block still delivers at the end of the window;
  - **availability**: the share of new-connection attempts in the window that answered.
  A row that never comes back counts at 60 000 ms.
- A run is void (rerun) when the bridge dropped packets of its own or the download carried nothing in the second
  before the block.
- The session containers' kernel has no IPv6, so the routed /64 (`-hop-prefix`) could not run. What is said about
  it below is **argued**.
- Lab artifact found and neutralised: on this kernel a server that sends with UDP GSO through the REDIRECT's
  reverse NAT loses almost everything (a redirected Hysteria 2 or Solomon download falls from 20 to about
  0.4 Mbit/s within seconds; **measured**, n=3 runs of each). Every row that uses the redirected range therefore
  runs its server with `QUIC_GO_DISABLE_GSO=true`, Hysteria 2 included. Whether a production kernel shows this
  was not tested; an operator who turns on `-hop-ports` should check it.

## 3. What the shipped build does (findings)

All **measured** in the addr cell, build 02aec29 (= dev 314acd61 plus lab code), n=10 unless said.

1. **A relay with one address has no answer to an address block.** Solomon 标准 with the installer's defaults
   never came back (ADDR3-SOLOMON). Neither did any single-address rival. That is the expected baseline.
2. **With two A records, 标准 comes back, but in 19.0 s, and the running download is lost** (row "标准 2 addresses":
   19 047 ± 29 ms, 0/10 survived, 90.5 MB of 150). The engine resolves the endpoint's name to up to three addresses
   and the reconnect race tries them (REL-A), so the mechanism exists. Three things make it slow:
   - **TCP 加速 (TCP-TERM) traffic does not arm the stall watchdog.** `Watchdog.NoteSend` is called for envelopes
     only. A terminated connection's CONNECT request and bytes are QUIC stream data, so with all traffic terminated
     the client has no outstanding send when the path dies. The supervisor first suspects the path at +12.2 s (the
     periodic health probe); with `exp:no-tcp-term` it suspects at +0.2 s (traced, 3 runs of each arm). This is not
     specific to blocks: any silent path death under TCP 加速 is noticed about 12 s late. The reconnect cell's 10 s
     outage is too short to show it. Reported to the lead as a bug.
   - **The pre-dial goes to the dead address.** On suspicion the supervisor pre-dials the address in use. With
     快速恢复连接 (0-RTT) phase 1 "wins" at once, phase 2 misses its liveness bound, and the cold rerun runs against
     the same address for the full phase-1 timeout: 5.6 s before the address race starts (traced).
   - **A terminated connection lives on one carrier connection.** The move to the other address is a new
     connection, so the download is reset (by design, TCP-TERM.md).
   Without TCP 加速 the same build recovers in 7.7 s and the download survives over WireGuard (row "no TCP 加速":
   7 724 ± 46 ms, 10/10).
3. **Endpoint hopping is not wired.** `netpath.QUICConn.Hop`, the relay's `-hop-ports` / `-hop-prefix` and the
   hop secret exist; the client never asks for the hop bit and nothing calls `Hop` (as LEDGER says:
   landed-not-wired). Hopping was designed as a throttle remedy (DESIGN15 I8), not as a reaction to a block.

## 4. The prototype

Everything is off by default; with the switches off every decision is the shipped one
(`wg.TestBlockHopOffIsInert`). Old relays are unaffected: the hop bit is only asked for while the switch is on,
and a relay that does not grant it simply offers no hop ports.

| Switch (core) | Lab env | What it does |
|---|---|---|
| `wg.EnableBlockHop` | `CUVEN_BLOCK_HOP=1` | **Reactive hop.** On a confirmed stall of the HTTPS/3 carrier, the QUIC connection validates up to three new paths at once (`netpath.QUICConn.HopRace`) and migrates to the first that answers: (1) a fresh socket to the address and port in use, (2) the same address on a hop port (when the relay granted `hop` and advertised `hr`), (3) another address of the relay (the endpoint's other A/AAAA records; on IPv6 also a hop address in the relay's /64). The connection, its streams and the WireGuard session move with it: no handshake, nothing reset. If no path validates and the relay has other addresses, the reconnect tries the stalled address last and drops the pre-dial to it. |
| `wg.EnableBlockHopEarly` | `CUVEN_BLOCK_HOP_EARLY=1` | **Race at suspicion.** The race starts at the watchdog's suspicion (a send unanswered for about 1.5 RTT) instead of after the confirmed stall. A second probe goes out on the old path at the same moment; the connection moves only if a new path validates while that probe stays unanswered. If the old path answers, the race is abandoned and nothing moves. |
| `wg.EnableTermWatch` | `CUVEN_TERM_WATCH=1` | A terminated connection's sends arm the stall watchdog (the fix for finding 2a; adds no packet). |
| `wg.EnableSilenceProbe` | `CUVEN_SILENCE_PROBE=1` | When packets were arriving at more than about 60 per second and then none arrives for max(250 ms, 3·SRTT) (+0–50 % jitter), one relay probe is sent. A download whose path dies is otherwise silent from the client's side. |
| `wg.EnableFastStall` (existing) | `CUVEN_FAST_STALL=1` | The watchdog's stall floor is 500 ms instead of 1 s. |

Relay side: nothing new. `-hop-ports first-last` (existing, 实验性) plus the installer's REDIRECT rule. For the
address hop the relay needs no flag at all: a second address on the same host, `-listen :443`, and both addresses
behind the endpoint's name.

Files: `core/netpath/hoprace.go` (the race: StartHopRace / Switch / Abandon), `core/wg/blockhop.go` (targets,
the stall and suspicion hooks, the silence probe), hooks of a few lines in `wg/carriers_supervise.go`,
`carriers_race.go`, `tcpterm.go`, `tunnel.go`. Tests: `netpath/hoprace_test.go` (4), `wg/blockhop_test.go` (3).

Why this is new, not Hysteria 2's port hopping:

- Hysteria 2 hops on a timer (30 s by default, 5 s at the least), blind, to a port of the same address. It cannot
  leave a blocked address.
- The reactive hop moves only when the path is silent, in about one round trip after detection, and it can move
  to another address of the relay. QUIC's own migration never changes the server address; this one does, by
  rewriting the destination under quic-go (`hopRaw`) while the relay's wildcard socket answers from the address
  the packet came to (measured on the wire: after the hop every relay packet has source 10.201.0.3).
- Because nothing is re-handshaken, TCP 加速's terminated connections survive, which a reconnect cannot give.

Limits found while building it:

- **The relay's QUIC stack follows three unvalidated paths per connection and forgets one only 5 s after its last
  packet** (quic-go `path_manager.go`: `maxPaths`, `pathTimeout`). So a race has at most three targets, and a
  stall within 5.5 s of a race does not race again (it falls through to the reconnect). On a single address with a
  blocked port and a race that failed, there is no second chance: the reconnect dials the blocked port.
- **Two relays are not two addresses.** A path to another relay process cannot validate; the hop fails after its
  budget (600 ms at 80 ms RTT) and the client reconnects there, with a new session (terminated connections reset).
- **Hop ports are UDP only.** The TCP carrier has no alternative port; an address:port block that also breaks the
  QUIC connection (app restart) leaves a single-address relay unreachable until the port is free again, unless the
  hop range also accepts new handshakes (see §8, the choice between the two redirect rules).

## 5. Results

**Measured**, lab, 20 Mbit/s and 80 ms RTT, 60 s window, mean ± 95 % Student-t half-interval. n=10 rows are the ones
a lead may rest on; n=3 rows only confirm that a row with no mechanism stays dead. Solomon builds: 02aec29 (shipped
rows of the addr cell), aa6d435 (prototype rows; the client code of the shipped rows is unchanged between them),
080d0a6 / c7a24a3 (n=3 rows, lab-only changes). Rivals: the versions.txt pins. Tables are generated by
`core/internal/fieldlab/results/r18-robustness-ipblock/summarize.py` from the raw runs beside it.

### 5.1 (b) Whole-address block, a second address available

| Row | n | came back | recovery, ms | longest stall, ms | MB in 60 s | running download survived |
|---|---|---|---|---|---|---|
| Solomon 标准, one address (shipped default) | 3 | 0/3 | 60 000 | 59 900 | 0.3 | 0/3 |
| Solomon 标准, 2 A records (shipped code) | 10 | 10/10 | 19 047 ± 29 | 21 090 ± 41 | 90.5 ± 0.1 | 0/10 |
| Solomon 标准, 2 A records, TCP 加速 off | 10 | 10/10 | 7 724 ± 46 | 9 950 ± 123 | 95.9 ± 3.3 | 10/10 |
| Solomon 标准, two relays (one per address) | 10 | 10/10 | 18 493 ± 1 029 | 20 480 ± 1 055 | 91.7 ± 2.3 | 0/10 |
| **Solomon + reactive hop** | 10 | 10/10 | **2 166 ± 55** | 1 930 ± 68 | 134.9 ± 0.1 | **10/10** |
| Solomon + reactive hop + fast stall | 10 | 10/10 | 1 546 ± 40 | 1 290 ± 63 | 136.4 ± 0.2 | 10/10 |
| **Solomon + reactive hop, race at suspicion** | 10 | 10/10 | **947 ± 42** | 700 ± 58 | 137.8 ± 0.2 | **10/10** |
| Solomon + reactive hop, two relays | 10 | 10/10 | 2 722 ± 89 | 4 730 ± 76 | 128.0 ± 0.1 | 0/10 |
| Solomon + hop at suspicion, two relays | 10 | 10/10 | 3 034 ± 50 | 5 030 ± 83 | 127.2 ± 0.1 | 0/10 |
| sing-box urltest over 2 × Hysteria 2, interval 10 s | 10 | 10/10 | 27 023 ± 15 | 30 290 ± 41 | 69.0 ± 0.2 | 0/10 |
| sing-box urltest over 2 × Hysteria 2, default 3 m | 10 | 0/10 | 60 000 | 59 890 ± 53 | 0.2 ± 0.1 | 0/10 |
| Hysteria 2 (BBR), server by name with 2 A records | 3 | 0/3 | 60 000 | 59 833 | 0.2 | 0/3 |
| Hysteria 2 (BBR) | 3 | 0/3 | 60 000 | 59 867 | 0.2 | 0/3 |
| TUIC v5 | 3 | 0/3 | 60 000 | 59 867 | 0.2 | 0/3 |
| WireGuard | 3 | 0/3 | 60 000 | 59 900 | 0.2 | 0/3 |
| VLESS-REALITY-Vision | 3 | 0/3 | 60 000 | 59 900 | 0.2 | 0/3 |

- The best rival is not a protocol but a client-side server group: sing-box's `urltest` over one outbound per
  address. With its default interval it does not notice within the window. At 10 s it comes back in 27 s and loses
  the connection. No rival protocol moves a live connection to another server address.
- NaiveProxy: not run (no client binary in this environment). It is a single-address TCP protocol; nothing in its
  design answers an address block.
- Two relays: the hop cannot validate a path to another process, so the reactive hop costs its budget (0.6 s) and
  then reconnects. It is still 6.8× faster than the shipped code, because the stall is seen at once and the
  reconnect starts with the other address. The race at suspicion does not help there (3.03 s against 2.72 s): a
  race that fails at suspicion is followed by the same wait for the confirmed stall.

### 5.2 (a) Address:port block

The censor drops TCP and UDP to the address and port the client's latest packet went to. Rows with a port range
have UDP 20000–20099 redirected to :443.

| Row | n | came back | recovery, ms | longest stall, ms | MB in 60 s | running download survived |
|---|---|---|---|---|---|---|
| Solomon 标准 (shipped default) | 3 | 0/3 | 60 000 | 59 833 | 0.2 | 0/3 |
| **Solomon + reactive hop, hop ports** | 10 | 10/10 | **2 189 ± 50** | 1 910 ± 53 | 134.9 ± 0.2 | 10/10 |
| Solomon + reactive hop + fast stall | 10 | 10/10 | 1 559 ± 29 | 1 270 ± 48 | 136.4 ± 0.1 | 10/10 |
| **Solomon + hop at suspicion, hop ports** | 10 | 10/10 | **967 ± 39** | 720 ± 56 | 137.8 ± 0.1 | 10/10 |
| Solomon + hop at suspicion, hop ports closed to Initials | 10 | 10/10 | 948 ± 40 | 680 ± 56 | 137.8 ± 0.1 | 10/10 |
| Hysteria 2 (BBR), port hopping, 5 s (documented minimum) | 10 | 10/10 | 3 066 ± 109 | 2 530 ± 151 | 133.8 ± 0.3 | 10/10 |
| Hysteria 2 (BBR), port hopping, 30 s (default) | 10 | 10/10 | 24 002 ± 1 110 | 23 350 ± 1 097 | 85.0 ± 2.7 | 10/10 |
| Hysteria 2 (BBR), no port hopping | 3 | 0/3 | 60 000 | 59 833 | 0.2 | 0/3 |
| TUIC v5 | 3 | 0/3 | 60 000 | 59 867 | 0.2 | 0/3 |
| WireGuard | 3 | 0/3 | 60 000 | 59 900 | 0.2 | 0/3 |
| VLESS-REALITY-Vision | 3 | 0/3 | 60 000 | 59 900 | 0.2 | 0/3 |

- **The shipped Solomon loses this cell to Hysteria 2's port hopping.** Both carriers use port 443 of one address.
- In this table the block always fell at the same point of Hysteria 2's hop interval (its timer starts at
  connect; the block came a fixed 9–10 s later), so its two rows are one phase, not the average. §5.3 repeats the
  cell with the block at a random phase; leads are claimed from §5.3.

### 5.3 (a) again, block at a random phase

The download runs 8 s plus a time in [0, 30 s) before the block, fixed per run index and the same for every row
(`-warm-jitter 30s`; the ten phases are spread over both of Hysteria 2's intervals). Build 080d0a6.

| Row | n | came back | recovery, ms | longest stall, ms | MB in 60 s | running download survived |
|---|---|---|---|---|---|---|
| **Solomon + reactive hop, hop ports** | 10 | 10/10 | **2 138 ± 65** | 1 870 ± 59 | 135.0 ± 0.2 | 10/10 |
| **Solomon + hop at suspicion, hop ports** | 10 | 10/10 | **884 ± 62** | 630 ± 83 | 138.0 ± 0.2 | 10/10 |
| Hysteria 2 (BBR), port hopping, 5 s | 10 | 10/10 | 4 275 ± 1 520 | 4 570 ± 1 447 | 129.0 ± 3.7 | 10/10 |
| Hysteria 2 (BBR), port hopping, 30 s (default) | 10 | 10/10 | 13 919 ± 6 326 | 13 350 ± 6 267 | 108.3 ± 14.8 | 10/10 |

- Hysteria 2's recovery is its timer: per run between 0.9 and 27.9 s at 30 s, between 0.9 and 7.7 s at 5 s.
  Solomon's does not depend on the phase (2.04–2.30 s; 0.76–1.02 s at suspicion).
- Hysteria 2 keeps its inner connection across a hop too (10/10): port hopping is its design, and at 5 s it is
  within a factor of two of the reactive hop. It pays for that with a port change every 5 s for the whole
  session, block or no block (§8).

### 5.4 (c) UDP-only block

| Row | n | came back | recovery, ms | longest stall, ms | MB in 60 s | running download survived |
|---|---|---|---|---|---|---|
| Solomon 标准 (shipped default) | 10 | 10/10 | 13 665 ± 556 | 15 690 ± 567 | 88.6 ± 1.9 | 0/10 |
| Solomon + reactive hop | 10 | 10/10 | 2 975 ± 43 | 4 970 ± 68 | 110.2 ± 1.2 | 0/10 |
| Solomon + hop at suspicion | 10 | 10/10 | 3 006 ± 66 | 5 000 ± 58 | 110.0 ± 1.5 | 0/10 |
| VLESS-REALITY-Vision | 10 | 10/10 | 567 ± 1 | 100 ± 0 | 143.9 ± 0.1 | 10/10 |
| Hysteria 2 (BBR) | 3 | 0/3 | 60 000 | 59 867 | 0.2 | 0/3 |
| TUIC v5 | 3 | 0/3 | 60 000 | 59 867 | 0.2 | 0/3 |
| WireGuard | 3 | 0/3 | 60 000 | 59 900 | 0.2 | 0/3 |

- **No lead here.** A TCP-only rival is not touched by a UDP block: VLESS shows no stall at all. Solomon is the
  only row that was on UDP and comes back, and the prototype cuts its recovery from 13.7 s to 3.0 s (the TCP 加速
  watchdog gap again), but the download is lost in the move to the TCP carrier and the recovery is five times
  VLESS's ordinary connect time.
- The hop race cannot win here (every UDP path is blocked); it costs its 0.6 s budget before the TCP reconnect.
  Pre-dialing TCP beside the race would remove most of that. Not built.

### 5.5 (d) Address blocked before the client starts

| Row | n | connected | launch to first inner byte, ms |
|---|---|---|---|
| Solomon 标准, 2 A records (shipped code) | 10 | 10/10 | 567 ± 8 |
| Solomon + reactive hop, 2 A records | 10 | 10/10 | 564 ± 5 |
| sing-box urltest over 2 × Hysteria 2 (default) | 10 | 10/10 | 15 381 ± 14 |
| Hysteria 2 (BBR), server by name with 2 A records | 10 | 0/10 | 60 000 |
| Solomon 标准, one address | 3 | 0/3 | 60 000 |
| Hysteria 2, TUIC v5, WireGuard, VLESS (one address each) | 3 each | 0/3 | 60 000 |

- This is the shipped REL-A address race (250 ms stagger), not the prototype: the prototype changes nothing at
  connect. Hysteria 2's own client, given a name with two addresses, uses the first and exits when it does not
  answer.

## 6. Leads

A lead here is a same-cell difference against the best rival at n ≥ 10 on both sides, with Welch's 95 % interval.

| Cell | Solomon row | Best rival (n=10) | Recovery: Solomon − rival, ms | Rival ÷ Solomon | MB in 60 s: Solomon − rival | Evidence |
|---|---|---|---|---|---|---|
| (b) address block, two addresses of one relay | reactive hop | sing-box urltest 10 s over 2 × Hysteria 2 | −24 858 ± 57 | 12.5× | +66.0 ± 0.3 | measured, lab |
| (b) same | hop at suspicion | same | −26 076 ± 44 | 28.5× | +68.8 ± 0.3 | measured, lab |
| (b) same | **shipped code**, 2 A records | same | −7 976 ± 31 | 1.42× | +21.5 ± 0.3 | measured, lab |
| (a) address:port block, random phase | reactive hop, hop ports | Hysteria 2 port hopping, 5 s (its minimum) | −2 137 ± 1 522 | 2.0× | +6.0 ± 3.7 | measured, lab |
| (a) same | hop at suspicion, hop ports | same | −3 392 ± 1 522 | 4.8× | +9.1 ± 3.7 | measured, lab |
| (a) same | reactive hop, hop ports | Hysteria 2 port hopping, 30 s (its default) | −11 781 ± 6 327 | 6.5× | +26.7 ± 14.8 | measured, lab |
| (a) same | **shipped code** | Hysteria 2 port hopping | never comes back (n=3) | – | – | **shipped Solomon loses** |
| (d) blocked before connect | **shipped code**, 2 A records | sing-box urltest (default) | −14 815 ± 16 | 27× | – | measured, lab |
| (c) UDP block | – | VLESS-REALITY-Vision | +2 409 ± 43 (prototype) | 0.19× | −33.7 ± 1.2 | **no lead: Solomon loses** |

Beyond recovery time, in (a) and (b) the reactive hop keeps the running inner TCP connection (10/10); in (b) no
rival does (0/10 for the server group, and the single-address rivals never come back).

What the leads rest on, and what is not shown:

- Lab only. One path class (clean, 20 Mbit/s, 80 ms). The censor is a silent null route in both directions; a
  censor that answers with resets or ICMP is detected sooner by everyone.
- The best rival in (b) is a client-side group of the rival's own servers, tuned off its default. A rival user
  with a different client (Clash's `fallback` or `url-test`, v2rayN's balancer) was not measured.
- The second address was reachable. A censor that blocks the relay's whole prefix, or finds the second address
  the same way it found the first, ends the lead (§9).

## Status at the pause (PARTIAL)

Measured, n=10 with 95 % intervals (lab; §5): the address-block cell (b), the address:port cell (a) at a fixed and at
a random block phase, the UDP cell (c), the cold-start cell (d). Measured, n=3: every single-address row of each
cell (all dead where expected), and the active-probe cell: a redirected hop range answers a QUIC long-header probe
on 3/3 ports in 3/3 runs, for Solomon's plain redirect and for Hysteria 2's port hopping alike; with the
short-header-only redirect it answers on 0/3 ports in 3/3 runs, and the reactive hop still works through it
(948 ± 40 ms, 10/10; `probes.jsonl`).

Not measured (stopped before or during the run):

- **False moves and cost with no block** (`extra.sh OUT quiet`: a download and page loads on clean, loss3 and
  loss10, counting races, moves at suspicion, silence probes, client CPU and peak RSS). The run was stopped as it
  started; any rows in `runs-quiet-partial.jsonl` are incomplete and support no claim. Until it runs, the race at
  suspicion's false-move rate on lossy paths, and the prototype's CPU, memory and byte cost, are **unknown**.
- **Tells.** Argued only: three path probes (≥ 1200 B each) from three new source ports within a millisecond
  after a stall, one of them to another address of the relay, with no handshake on that 4-tuple; one probe packet
  250–375 ms after a burst ends. No classifier was run on either.
- The routed IPv6 /64 (no IPv6 in the lab kernel), NaiveProxy (no client binary), any path class but clean, any
  field or device run.
- Not built: a TCP pre-dial beside the race (would shorten the UDP cell), a retry of a failed race after the
  relay's 5 s path memory, alternates carried in-band instead of by DNS.

Operator needs, as far as established: hop ports need `-hop-ports` and the REDIRECT rule (and a check that UDP
GSO survives the redirect on the production kernel, §2); the address hop needs a second address on the same host,
the relay listening on both, and both behind the endpoint's name; a second relay gets the reconnect path only.

Resume: `core/internal/fieldlab/results/r18-robustness-ipblock/extra.sh OUT quiet` (rerun until it exits 0), then
`python3 summarize.py`.
