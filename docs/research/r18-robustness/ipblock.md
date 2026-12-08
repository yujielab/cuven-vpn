# R18 robustness · sub-track ipblock: recovery from a blocked relay address

Status: DRAFT (campaign running). Every figure below is labelled **measured** (lab, with n and the 95 % interval),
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

RESULTS-PLACEHOLDER
