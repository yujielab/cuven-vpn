package mobile

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/romeclient"
)

// 例外网络 never covers the Rome relay: StartRome adds the link's TLS name and entrances to the exemption layer's
// server set, whether the engine is attached before or after it starts (the app keeps no Rome address). Another
// engine attached later takes them out again.
func TestRomeServersJoinTheExemptionServerSet(t *testing.T) {
	saved := dialRomeSession
	dialRomeSession = func(context.Context, romeclient.Config) (*romeclient.Session, error) {
		return nil, errors.New("no relay in this test")
	}
	t.Cleanup(func() { dialRomeSession = saved })
	entrance := netip.MustParseAddr("93.184.216.34")
	l := rome.Link{Name: "test", Hosts: []netip.Addr{entrance}, Port: 443, SNI: "relay.ok-site.com"}
	l.Seed[0] = 1
	link, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	const rules = `{"v":1,"enabled":true,"revision":3,"rules":[{"domain":"ok-site.com"},{"domain":"other-site.com"}]}`
	for _, attachFirst := range []bool{false, true} {
		bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`)
		if err != nil {
			t.Fatal(err)
		}
		if err := bypass.SetRules(rules); err != nil || bypass.RuleCount() != 2 {
			t.Fatalf("SetRules: %d rules, %v", bypass.RuleCount(), err)
		}
		engine := NewEngine()
		if attachFirst {
			bypass.Attach(engine)
		}
		_ = engine.StartRome(link, 1380, false, false) // the session fails; the server set is in place before
		if !attachFirst {
			bypass.Attach(engine)
		}
		if n := bypass.RuleCount(); n != 1 || bypass.director.Matches("www.ok-site.com") {
			t.Fatalf("attach first %t: %d rules; a rule covering the relay's name stayed in effect", attachFirst, n)
		}
		if !bypass.director.Matches("www.other-site.com") {
			t.Fatalf("attach first %t: the other rule went away", attachFirst)
		}
		// The next connection attempt is another engine, without Rome: the rule applies again.
		next := NewEngine()
		bypass.Attach(next)
		if n := bypass.RuleCount(); n != 2 {
			t.Fatalf("attach first %t: %d rules after another engine attached, want 2", attachFirst, n)
		}
		engine.Stop()
		next.Stop()
		bypass.Close()
	}
}

// Attach and StartRome race (lock order: Bypass.mu → Engine.rome.mu, released → the director's; StartRome calls
// SetServers outside Engine.rome.mu). Under -race, and the set ends up the engine's either way.
func TestRomeServersAttachRacesStart(t *testing.T) {
	saved := dialRomeSession
	dialRomeSession = func(context.Context, romeclient.Config) (*romeclient.Session, error) {
		return nil, errors.New("no relay in this test")
	}
	t.Cleanup(func() { dialRomeSession = saved })
	l := rome.Link{Name: "test", Hosts: []netip.Addr{netip.MustParseAddr("93.184.216.34")}, Port: 443,
		SNI: "relay.ok-site.com"}
	l.Seed[0] = 1
	link, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`)
		if err != nil {
			t.Fatal(err)
		}
		_ = bypass.SetRules(`{"v":1,"enabled":true,"revision":1,"rules":[{"domain":"ok-site.com"}]}`)
		engine := NewEngine()
		done := make(chan struct{})
		go func() { defer close(done); _ = engine.StartRome(link, 1380, false, false) }()
		bypass.Attach(engine)
		<-done
		if n := bypass.RuleCount(); n != 0 {
			t.Fatalf("%d rules in effect, want 0 (the relay's name is covered)", n)
		}
		engine.Stop()
		bypass.Close()
	}
}

// An old engine's late push never replaces the next engine's set: the director orders them, and an engine that is
// no longer attached skips (dns).
func TestRomeServersOldEngineLatePush(t *testing.T) {
	saved := dialRomeSession
	dialRomeSession = func(context.Context, romeclient.Config) (*romeclient.Session, error) {
		return nil, errors.New("no relay in this test")
	}
	t.Cleanup(func() { dialRomeSession = saved })
	l := rome.Link{Name: "test", Hosts: []netip.Addr{netip.MustParseAddr("93.184.216.34")}, Port: 443,
		SNI: "relay.ok-site.com"}
	l.Seed[0] = 1
	link, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	_ = bypass.SetRules(`{"v":1,"enabled":true,"revision":1,"rules":[{"domain":"ok-site.com"}]}`)
	old := NewEngine()
	bypass.Attach(old)
	next := NewEngine() // not Rome: no servers
	bypass.Attach(next)
	_ = old.StartRome(link, 1380, false, false) // the old engine's late push
	if n := bypass.RuleCount(); n != 1 {
		t.Fatalf("%d rules in effect: the old engine's late push replaced the next engine's set", n)
	}
	old.Stop()
	next.Stop()
}
