package mobile

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// pathTunnel is a packet stack that follows network changes.
type pathTunnel struct {
	recordingTunnel
	hints    []netpath.Hint
	accept   bool
	checks   atomic.Int32
	counters netpath.Counters
	level    cover.Level
}

func (p *pathTunnel) NetworkChanged(h netpath.Hint) bool {
	p.hints = append(p.hints, h)
	return p.accept
}

func (p *pathTunnel) CheckConnection() bool {
	p.checks.Add(1)
	return true
}

func (p *pathTunnel) Counters() netpath.Counters   { return p.counters }
func (p *pathTunnel) RelayCoverLevel() cover.Level { return p.level }

func resetHint(t *testing.T) {
	t.Helper()
	previous := lastHint.Load()
	t.Cleanup(func() { lastHint.Store(previous) })
}

func TestNetworkChangedIdleEngineRecordsHint(t *testing.T) {
	resetHint(t)
	engine := NewEngine()
	if engine.NetworkChanged(true, "en0", 4, 1, netpath.FlagIPv4|netpath.FlagIPv6) {
		t.Fatal("an idle engine handled a network change")
	}
	want := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4 | netpath.FlagIPv6}
	if got := currentHint(); got != want {
		t.Fatalf("recorded %+v, want %+v", got, want)
	}
	if engine.CheckConnection() || engine.RelayCoverLevel() != -1 {
		t.Fatal("an idle engine checked its connection or reported a cover level")
	}
	// The next start binds its first sockets to the recorded path.
	var got wg.Config
	hookWireGuard(t, func(_ context.Context, cfg wg.Config, _ int) (packetTunnel, error) {
		got = cfg
		return &recordingTunnel{}, nil
	})
	if err := engine.StartWireGuard("192.0.2.1:443", "private", "public", "", "relay", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	defer engine.Stop()
	if got.Hint != want || got.Obfuscation != cover.Balanced || got.SessionCaches == nil {
		t.Fatalf("wg.Config hint %+v, level %v, caches %v", got.Hint, got.Obfuscation, got.SessionCaches)
	}
}

func TestParseHint(t *testing.T) {
	for _, test := range []struct {
		name               string
		ifname             string
		index, kind, flags int64
		want               netpath.Hint
	}{
		{"valid", "pdp_ip0", 7, 2, 1 | 2 | 4, netpath.Hint{Available: true, Name: "pdp_ip0", Index: 7, Type: netpath.InterfaceCellular, Flags: 7}},
		{"long name", strings.Repeat("x", 33), 7, 3, 0, netpath.Hint{Available: true, Index: 7, Type: netpath.InterfaceWired}},
		{"32-byte name", strings.Repeat("x", 32), 0, 0, 0, netpath.Hint{Available: true, Name: strings.Repeat("x", 32)}},
		{"negative index", "en0", -1, 1, 0, netpath.Hint{Available: true, Name: "en0", Type: netpath.InterfaceWiFi}},
		{"huge index", "en0", 1 << 31, 1, 0, netpath.Hint{Available: true, Name: "en0", Type: netpath.InterfaceWiFi}},
		{"largest index", "en0", 1<<31 - 1, 1, 0, netpath.Hint{Available: true, Name: "en0", Index: 1<<31 - 1, Type: netpath.InterfaceWiFi}},
		{"unknown type", "en0", 1, 4, 0, netpath.Hint{Available: true, Name: "en0", Index: 1}},
		{"negative type", "en0", 1, -1, 0, netpath.Hint{Available: true, Name: "en0", Index: 1}},
		{"unknown flags", "en0", 1, 1, 0xff0 | 8, netpath.Hint{Available: true, Name: "en0", Index: 1, Type: netpath.InterfaceWiFi, Flags: 8}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := parseHint(true, test.ifname, test.index, test.kind, test.flags); got != test.want {
				t.Fatalf("parseHint = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestNetworkChangedRunningEngine(t *testing.T) {
	resetHint(t)
	stack := &pathTunnel{accept: true, level: cover.Strong, counters: netpath.Counters{
		PaddingBytesSent: 10, PaddingBytesReceived: 20, CoverBytesSent: 30, CoverBytesReceived: 40,
		CarrierReconnects: 1, PathMigrations: 2, CarrierFallbacks: 3,
	}}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
	engine := NewEngine()
	if err := engine.SetObfuscationLevel(2); err != nil {
		t.Fatal(err)
	}
	if err := engine.StartWireGuard("192.0.2.1:443", "private", "public", "", "relay", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if !engine.NetworkChanged(false, "", 0, 0, 0) {
		t.Fatal("the running engine did not handle the change")
	}
	stack.accept = false
	if engine.NetworkChanged(true, "pdp_ip0", 9, 2, netpath.FlagIPv6) {
		t.Fatal("NetworkChanged hid the transport's refusal")
	}
	if len(stack.hints) != 2 || stack.hints[0].Available || stack.hints[1].Name != "pdp_ip0" {
		t.Fatalf("transport saw %+v", stack.hints)
	}
	if !engine.CheckConnection() || stack.checks.Load() != 1 {
		t.Fatal("CheckConnection did not reach the transport")
	}
	if level := engine.RelayCoverLevel(); level != 2 {
		t.Fatalf("RelayCoverLevel = %d", level)
	}
	stats := engine.Stats()
	if stats.PaddingBytesSent != 10 || stats.PaddingBytesReceived != 20 || stats.CoverBytesSent != 30 ||
		stats.CoverBytesReceived != 40 || stats.CarrierReconnects != 1 || stats.PathMigrations != 2 || stats.CarrierFallbacks != 3 {
		t.Fatalf("Stats() = %+v", *stats)
	}
	if err := engine.SetObfuscationLevel(0); !errors.Is(err, errEngineUsed) {
		t.Fatalf("SetObfuscationLevel after start returned %v", err)
	}
	engine.Stop()
	// Totals stay readable after Stop.
	if after := engine.Stats(); after.CarrierFallbacks != 3 || after.PathMigrations != 2 {
		t.Fatalf("Stats() after Stop = %+v", *after)
	}
	if engine.NetworkChanged(true, "en0", 1, 1, 0) || engine.CheckConnection() || engine.RelayCoverLevel() != -1 {
		t.Fatal("a stopped engine handled a network change")
	}
}

func TestSetObfuscationLevel(t *testing.T) {
	engine := NewEngine()
	if engine.obfuscationLevel() != cover.Balanced {
		t.Fatalf("new engine level %v", engine.obfuscationLevel())
	}
	for _, level := range []int64{-1, 3, 100} {
		if err := engine.SetObfuscationLevel(level); !errors.Is(err, errInvalidLevel) {
			t.Fatalf("level %d returned %v", level, err)
		}
	}
	for _, level := range []int64{0, 2, 1} {
		if err := engine.SetObfuscationLevel(level); err != nil || engine.obfuscationLevel() != cover.Level(level) {
			t.Fatalf("level %d: %v", level, err)
		}
	}
}

func TestProfileCaches(t *testing.T) {
	a := cachesFor("test", []byte("a"), secretDigest("key"))
	if cachesFor("test", []byte("a"), secretDigest("key")) != a {
		t.Fatal("the same profile got new caches")
	}
	if cachesFor("test", []byte("a"), secretDigest("other key")) == a || cachesFor("test", []byte("a"), []byte("b")) == a {
		t.Fatal("different profiles share caches")
	}
	// Four more profiles evict the least recently used one.
	for i := range profileCacheSize {
		cachesFor("evict", []byte{byte(i)})
	}
	if cachesFor("test", []byte("a"), secretDigest("key")) == a {
		t.Fatal("the cache keeps more than four profiles")
	}
}
