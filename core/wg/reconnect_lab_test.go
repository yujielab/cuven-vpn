//go:build advlab

package wg

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestReconnectLab measures time to the first inner byte after a start: the time from the start of Open to the
// first inner packet reaching the WireGuard server's TUN (pushed as soon as Open returns, so the WireGuard
// handshake is included). Cases, each on a fresh relay and path:
//
//   - cold: HTTPS/3 with empty session caches (no ticket);
//   - ticket: an extension restart with a keychain ticket: a first tunnel fills the caches, its tickets go through
//     ExportTickets/ImportTickets (what SessionTicketKeychain stores) into new caches, and a second tunnel opens
//     with 快速恢复连接 on and a relay with -early-data;
//   - wg: bare wireguard-go at MTU 1280 over the same path (reference).
//
// For ticket, used0rtt is the carrier connection's ConnectionState().Used0RTT (quic-go's own record that the relay
// accepted 0-RTT data), not an inference from timing. CUVEN_PERF=1 with the advlab tag; CUVEN_PERF_RUNS sets n.
//
//	cd core && CUVEN_PERF=1 CUVEN_PERF_RUNS=3 go test -tags advlab ./wg -run '^TestReconnectLab$' -count=1 -v
func TestReconnectLab(t *testing.T) {
	perfRequire(t)
	setFastResume(t, true)
	cells := []struct {
		name string
		loss float64
	}{{"clean80", 0}, {"loss1-80", 0.01}}
	var table strings.Builder
	table.WriteString("| path | case | run | open ms | first byte ms | 0-RTT |\n|---|---|---|---|---|---|\n")
	for _, cell := range cells {
		impair := perfImpair{delay: 40 * time.Millisecond, loss: cell.loss}
		for run := range perfRuns() {
			for _, c := range []string{"cold", "ticket", "wg"} {
				name := fmt.Sprintf("%s/%s/run%d", cell.name, c, run+1)
				t.Run(name, func(t *testing.T) {
					open, first, used := reconnectCase(t, c, impair)
					zero := "-"
					if c == "ticket" {
						zero = fmt.Sprint(used)
					}
					fmt.Fprintf(&table, "| %s | %s | %d | %.0f | %.0f | %s |\n", cell.name, c, run+1,
						open.Seconds()*1000, first.Seconds()*1000, zero)
				})
			}
		}
	}
	t.Log("\n" + table.String())
	if path := os.Getenv("CUVEN_RECONNECT_TABLE"); path != "" {
		_ = os.WriteFile(path, []byte(table.String()), 0o600)
	}
}

// reconnectCase runs one case and returns the time Open took, the time to the first inner byte (from the start of
// Open), and, for ticket, whether the measured connection used 0-RTT.
func reconnectCase(t *testing.T, c string, impair perfImpair) (open, first time.Duration, used bool) {
	path := perfPath{carrier: CarrierHTTPS3, impaired: true, up: impair, down: impair}
	if c == "wg" {
		path.carrier = CarrierNone
	}
	caches := NewSessionCaches()
	var opened *Config // perfStart's own Config: Endpoint is set after configure
	path.configure = func(client *Config, _ *cuventransport.RelayConfig) {
		client.SessionCaches = caches
		opened = client
	}
	path.relayOptions = func(o *cuventransport.HTTPS3Options) { o.EarlyData = true }
	env := perfStart(t, path)
	if c != "ticket" {
		first = env.opened + reconnectFirstByte(t, env, 1)
		return env.opened, first, false
	}
	// The first connection's tickets, after its handshake, as the extension keeps them (a few seconds after it).
	reconnectFirstByte(t, env, 1)
	itestWait(t, 10*time.Second, "a ticket and remembered SETTINGS", func() bool {
		return len(caches.persona.early.relays()) > 0 && reconnectHasTicket(caches)
	})
	saved := caches.ExportTickets()
	if len(saved) == 0 {
		t.Fatal("nothing to export after a connection")
	}
	env.client.Close()
	restarted := NewSessionCaches()
	if err := restarted.ImportTickets(saved); err != nil {
		t.Fatal(err)
	}
	cfg := *opened
	cfg.SessionCaches = restarted
	started := time.Now()
	env.client = itestOpen(t, t.Context(), cfg, itestHealth())
	open = time.Since(started)
	first = open + reconnectFirstByte(t, env, 2)
	if carrier, ok := env.carrierConn().(*https3Carrier); ok {
		used = carrier.conn.ConnectionState().Used0RTT
	}
	return open, first, used
}

func reconnectHasTicket(caches *SessionCaches) bool {
	_, ok := caches.quicTLS.Get(testServerName)
	return ok
}

// reconnectFirstByte pushes numbered inner packets (one every 10 ms, as an app retrying) until one reaches the
// WireGuard server's TUN and returns the time from the first push.
func reconnectFirstByte(t *testing.T, env *perfEnv, sequence uint64) time.Duration {
	t.Helper()
	start := time.Now()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(15 * time.Second)
	packet := itestNumberedPacket(itestClient, itestServer, sequence)
	perfPush(env.client.tun, packet, nil)
	for {
		select {
		case got := <-env.server.tun.egress:
			if len(got) >= itestNumbered && binary.BigEndian.Uint64(got[itestNumbered-8:]) == sequence {
				return time.Since(start)
			}
		case <-tick.C:
			perfPush(env.client.tun, packet, nil)
		case <-deadline:
			t.Fatal("no inner packet reached the server within 15 s")
		}
	}
}
