package mobile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	previous, cost := lastHint.Load(), pathCost.Load()
	t.Cleanup(func() { lastHint.Store(previous); pathCost.Store(cost) })
}

// resetNetworkIdentity starts a test without a network identity and restores
// the previous one afterwards.
func resetNetworkIdentity(t *testing.T) {
	t.Helper()
	previous := networkIdentity.Load()
	networkIdentity.Store(nil)
	t.Cleanup(func() { networkIdentity.Store(previous) })
}

func TestNetworkChangedIdleEngineRecordsHint(t *testing.T) {
	resetHint(t)
	resetNetworkIdentity(t)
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

func TestNetworkDigest(t *testing.T) {
	identities := []string{"192.168.1.1", "192.168.0.1", "10.0.0.1", "fe80::1%en0", "2001:db8::1"}
	seen := map[string]string{}
	for _, identity := range identities {
		digest := networkDigest(identity)
		if len(digest) != networkDigestLength {
			t.Fatalf("digest of %q has %d characters", identity, len(digest))
		}
		if _, err := hex.DecodeString(digest); err != nil {
			t.Fatalf("digest of %q is not hexadecimal: %q", identity, digest)
		}
		if strings.Contains(digest, identity) {
			t.Fatalf("digest %q contains its input", digest)
		}
		// The same identity gives the same digest within the process.
		if again := networkDigest(identity); again != digest {
			t.Fatalf("digest of %q changed from %q to %q", identity, digest, again)
		}
		if other, ok := seen[digest]; ok {
			t.Fatalf("%q and %q share the digest %q", other, identity, digest)
		}
		seen[digest] = identity
	}
	// The digest is salted: it is not the plain SHA-256 prefix of the input.
	plain := sha256Hex("192.168.1.1")[:networkDigestLength]
	if networkDigest("192.168.1.1") == plain {
		t.Fatal("the digest is not salted")
	}
	if len(networkSalt()) != networkSaltSize || string(networkSalt()) != string(networkSalt()) {
		t.Fatal("the salt is not 32 bytes made once")
	}
}

func TestSetNetworkIdentity(t *testing.T) {
	resetNetworkIdentity(t)
	if currentNetwork() != "" {
		t.Fatal("a network identity is set before SetNetworkIdentity")
	}
	SetNetworkIdentity("192.168.1.1")
	home := currentNetwork()
	if home != networkDigest("192.168.1.1") || strings.Contains(home, "192.168") {
		t.Fatalf("stored %q", home)
	}
	SetNetworkIdentity("192.168.1.1")
	if currentNetwork() != home {
		t.Fatal("the same identity gave another digest")
	}
	SetNetworkIdentity("10.0.0.1")
	if office := currentNetwork(); office == home || office == "" {
		t.Fatalf("another identity stored %q", office)
	}
	SetNetworkIdentity("")
	if currentNetwork() != "" {
		t.Fatal("an empty identity did not clear it")
	}
}

func TestNetworkChangedUsesLatestIdentity(t *testing.T) {
	resetHint(t)
	resetNetworkIdentity(t)
	stack := &pathTunnel{accept: true}
	var started wg.Config
	hookWireGuard(t, func(_ context.Context, cfg wg.Config, _ int) (packetTunnel, error) {
		started = cfg
		return stack, nil
	})
	engine := NewEngine()
	defer engine.Stop()

	// The identity set before the first report reaches the first start.
	SetNetworkIdentity("192.168.1.1")
	home := networkDigest("192.168.1.1")
	if engine.NetworkChanged(true, "en0", 4, 1, netpath.FlagIPv4) {
		t.Fatal("an idle engine handled a network change")
	}
	if got := currentHint(); got.Network != home || got.Key() != "1/en0/"+home {
		t.Fatalf("recorded %+v, key %q", got, got.Key())
	}
	if err := engine.StartWireGuard("192.0.2.1:443", "private", "public", "", "relay", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if started.Hint.Network != home {
		t.Fatalf("the first start got network %q, want %q", started.Hint.Network, home)
	}

	// Another network on the same interface reaches the running transport.
	SetNetworkIdentity("10.0.0.1")
	office := networkDigest("10.0.0.1")
	if !engine.NetworkChanged(true, "en0", 4, 1, netpath.FlagIPv4) {
		t.Fatal("the running engine did not handle the change")
	}
	SetNetworkIdentity("")
	if !engine.NetworkChanged(true, "pdp_ip0", 9, 2, netpath.FlagIPv4) {
		t.Fatal("the running engine did not handle the change")
	}
	if len(stack.hints) != 2 || stack.hints[0].Network != office || stack.hints[1].Network != "" ||
		stack.hints[1].Key() != "2/pdp_ip0" || !stack.hints[0].SameInterface(started.Hint) {
		t.Fatalf("transport saw %+v", stack.hints)
	}
	for _, hint := range stack.hints {
		if strings.Contains(hint.Key(), "10.0.0.1") || strings.Contains(hint.Key(), "192.168") {
			t.Fatalf("key %q contains an address", hint.Key())
		}
	}

	// The exemption layer records the identity too.
	bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"ipv6":false,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	SetNetworkIdentity("172.16.0.1")
	bypass.NetworkChanged(true, "en0", 4, 1, netpath.FlagIPv4)
	if got := currentHint(); got.Network != networkDigest("172.16.0.1") || got.Name != "en0" {
		t.Fatalf("Bypass recorded %+v", got)
	}
}

// The extension sets no identity while no path is usable, so a short outage
// on one network keeps that network's key: the carrier memory sees one key
// before, during and after it. A new identity alone reaches no running
// transport.
func TestNetworkIdentityAcrossOutage(t *testing.T) {
	resetHint(t)
	resetNetworkIdentity(t)
	stack := &pathTunnel{accept: true}
	var started wg.Config
	hookWireGuard(t, func(_ context.Context, cfg wg.Config, _ int) (packetTunnel, error) {
		started = cfg
		return stack, nil
	})
	engine := NewEngine()
	defer engine.Stop()

	SetNetworkIdentity("192.168.1.1")
	home := "1/en0/" + networkDigest("192.168.1.1")
	engine.NetworkChanged(true, "en0", 4, 1, netpath.FlagIPv4)
	if err := engine.StartWireGuard("192.0.2.1:443", "private", "public", "", "relay", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if started.Hint.Key() != home {
		t.Fatalf("the first start got key %q, want %q", started.Hint.Key(), home)
	}

	// Wi-Fi drops and comes back on the same network; the extension keeps
	// the interface's name and index while it is down.
	if !engine.NetworkChanged(false, "en0", 4, 1, 0) || !engine.NetworkChanged(true, "en0", 4, 1, netpath.FlagIPv4) {
		t.Fatal("the running engine did not handle the change")
	}
	if len(stack.hints) != 2 || stack.hints[0].Available || !stack.hints[1].Available {
		t.Fatalf("transport saw %+v", stack.hints)
	}
	for _, hint := range stack.hints {
		if hint.Key() != home {
			t.Fatalf("key %q during the outage, want %q", hint.Key(), home)
		}
	}

	// Another identity is kept for the next report, not sent on its own.
	SetNetworkIdentity("10.0.0.1")
	if len(stack.hints) != 2 || currentHint().Key() != home {
		t.Fatalf("a new identity alone reached the transport: %+v, recorded %q", stack.hints, currentHint().Key())
	}
	engine.NetworkChanged(true, "en0", 4, 1, netpath.FlagIPv4)
	if office := "1/en0/" + networkDigest("10.0.0.1"); len(stack.hints) != 3 || stack.hints[2].Key() != office {
		t.Fatalf("transport saw %+v, want key %q last", stack.hints, office)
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

func sha256Hex(text string) string {
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:])
}
