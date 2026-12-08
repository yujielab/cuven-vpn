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

RESULTS-PLACEHOLDER
