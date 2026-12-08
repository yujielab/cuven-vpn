package netpath

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestHopMigrationLatency (R18 stealth / IP-block area 2, lab only): the "mechanism if wired" number for endpoint
// hopping. netpath.QUICConn.Hop migrates a live QUIC connection to a new address by AddPath → Probe → Switch,
// WITHOUT a new handshake — so if the client auto-hop were wired (it is not today, carriers_throttle.go:692), the
// recovery after it decided to hop would be this migration latency, not a reconnect. This measures only the
// migration (a Hop call to a live address and the first inner carry on the new path); it does NOT include the
// detection that would trigger it, which is the unwired part, nor a routed /64 (hop here is to a second loopback
// address, which QUICConn.Hop accepts directly). Compare to the shipped multi-address reconnect failover, which
// measured 2.4 s end-to-end including stall detection (core/wg TestIPBlockMultiAddrRecovery): a live migration is
// expected to be far cheaper than a reconnect, so wiring the hop would, if anything, widen the IP-block lead.
func TestHopMigrationLatency(t *testing.T) {
	const runs = 10
	server := startQUICServerAt(t, "0.0.0.0:0")
	port := server.addr.Port()
	remote := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	hop := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port)

	var sum, max time.Duration
	var min time.Duration = time.Hour
	for i := 0; i < runs; i++ {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		conn, err := DialQUIC(ctx, remote, Hint{}, server.tlsConfig, &quic.Config{})
		if err != nil {
			cancel()
			t.Fatalf("dial: %v", err)
		}
		stream, err := conn.Conn.OpenStreamSync(ctx)
		if err != nil {
			conn.Close(0, "")
			cancel()
			t.Fatalf("open stream: %v", err)
		}
		first := ask(t, stream)
		start := time.Now()
		if err := conn.Hop(ctx, Hint{}, hop); err != nil {
			conn.Close(0, "")
			cancel()
			t.Fatalf("hop: %v", err)
		}
		askUntilMoved(t, stream, first) // returns once the new path carries the inner request/response
		d := time.Since(start)
		sum += d
		if d < min {
			min = d
		}
		if d > max {
			max = d
		}
		conn.Close(0, "")
		cancel()
	}
	t.Logf("RESULT hop-migration-latency n=%d mean=%v min=%v max=%v (loopback live migration, AddPath+Probe+Switch; excludes the unwired detection/trigger)",
		runs, (sum / runs).Round(time.Microsecond), min.Round(time.Microsecond), max.Round(time.Microsecond))
}
