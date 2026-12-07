package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// TestNetworkChangeDebounce (A1): a network change whose updates end on the path the carrier already uses (iOS's
// NWPath update storm: Wi-Fi → cellular → Wi-Fi faster than the supervisor turns) neither migrates nor redials; a
// change that ends elsewhere still migrates, and the carrier then belongs to the new path.
func TestNetworkChangeDebounce(t *testing.T) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4}
	cell := netpath.Hint{Available: true, Name: "pdp_ip0", Index: 9, Type: netpath.InterfaceCellular, Flags: netpath.FlagIPv4 | netpath.FlagExpensive}
	cfg := env.cfg
	cfg.Hint = wifi
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	m := client.mgr
	carrier := m.current.Load()
	if !carrier.path.SameInterface(wifi) {
		t.Fatalf("carrier dialed on %+v, want %+v", carrier.path, wifi)
	}

	// The flap as the supervisor sees it: the latest path is where the carrier is, and a change is posted.
	m.hint.Store(&cell)
	m.hint.Store(&wifi)
	post(m.netCh)
	failoverWait(t, 5*time.Second, "the debounce", func() bool { return m.pathDebounced.Load() == 1 })
	if got := client.Counters().PathMigrations; got != 0 || m.current.Load() != carrier || m.reconnects.Load() != 0 {
		t.Fatalf("a flap back to the carrier's path moved it: %d migrations, %d reconnects, replaced %v",
			got, m.reconnects.Load(), m.current.Load() != carrier)
	}

	// Through the public entry point: the same flap, ending on Wi-Fi.
	client.NetworkChanged(cell)
	client.NetworkChanged(wifi)
	time.Sleep(300 * time.Millisecond)
	migrated := client.Counters().PathMigrations
	if migrated > 1 || m.reconnects.Load() != 0 {
		t.Fatalf("a flap cost %d migrations, %d reconnects", migrated, m.reconnects.Load())
	}

	// A real change still moves the carrier, and the carrier then belongs to the new path.
	client.NetworkChanged(cell)
	failoverWait(t, 5*time.Second, "the migration", func() bool { return client.Counters().PathMigrations == migrated+1 })
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
	if c := m.current.Load(); c != carrier || !c.path.SameInterface(cell) {
		t.Fatalf("after the move: replaced %v, path %+v", c != carrier, c.path)
	}
}
