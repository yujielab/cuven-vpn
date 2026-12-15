// Package recoverylab measures how the product's Cuven Rome client (core/romeclient) and relay recover from a path
// outage, in one process over a real kernel path: the relay listens inside a network namespace, the client dials
// from the root namespace, and two TUN devices joined by a userspace path (delay, rate, a switch that drops every
// packet both ways) carry the packets, so QUIC's and the kernel TCP's own timers decide, as on the field lab's
// bridge. It is an emulation of the lab's cells, not the lab:
//
//   - reconnect (the matrix's cell): one connect proves the tunnel, every packet is dropped for the outage, then a
//     new inner connection is attempted every 100 ms (each with max(1 s, 4 RTT) to answer); the figure is the
//     earliest first byte after the path's return;
//   - blackout (continuity's cell): a download, a total blackout in the middle; the figure is the longest stall of
//     the inner data.
//
// The inner connections are romeclient flows driven as core/tunnel drives them (no device netstack, so the lab's
// per-attempt driver start of about 10 ms is not in the figures). It also counts what the client put on the wire
// during the outage (packets, QUIC long-header packets, TCP SYNs): the tells of each experiment switch.
//
// It needs Linux, root, iproute2 and /dev/net/tun, and runs only with its build tag:
//
//	cd core && CUVEN_RECOVERY_EXP=probe-heard=off go test -tags recoverylab -count=1 -v -run 'Reconnect|Blackout' ./internal/rometest/recoverylab
//
// CUVEN_RECOVERY_EXP is the experiment set (core/rome/exp; client and relay share the process), CUVEN_RECOVERY_CARRIER
// q, t or empty (the link's order), CUVEN_RECOVERY_RUNS the runs per cell (default 3), CUVEN_RECOVERY_OUTAGE the
// reconnect outage (default 10s), CUVEN_RECOVERY_IDLE=1 lets the first flow finish before the outage starts.
package recoverylab
