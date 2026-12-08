package wg

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// udpDrop is a UDP forwarder from a fixed listen address to the relay; Block() makes it drop every datagram both
// ways (a blackhole: no ICMP, no RST), the loopback stand-in for an IP block of the listen address.
type udpDrop struct {
	blocked atomic.Bool
}

func startUDPDrop(t *testing.T, listen netip.AddrPort, relay netip.AddrPort) *udpDrop {
	t.Helper()
	pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		t.Fatalf("listen %v: %v", listen, err)
	}
	t.Cleanup(func() { pc.Close() })
	d := &udpDrop{}
	var mu sync.Mutex
	ups := map[netip.AddrPort]*net.UDPConn{}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, u := range ups {
			u.Close()
		}
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if d.blocked.Load() {
				continue
			}
			mu.Lock()
			u := ups[from]
			if u == nil {
				u, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relay))
				if err != nil {
					mu.Unlock()
					continue
				}
				ups[from] = u
				go func(u *net.UDPConn, client netip.AddrPort) {
					b := make([]byte, 65535)
					for {
						m, err := u.Read(b)
						if err != nil {
							return
						}
						if d.blocked.Load() {
							continue
						}
						pc.WriteToUDPAddrPort(b[:m], client)
					}
				}(u, from)
			}
			mu.Unlock()
			u.Write(buf[:n])
		}
	}()
	return d
}

func (d *udpDrop) Block() { d.blocked.Store(true) }

// TestIPBlockMultiAddrRecovery (R18 stealth / IP-block area 2, lab only): Solomon's shipped multi-ADDRESS relay
// failover under a mid-session IP BLACKHOLE of the address in use. A relay hostname resolves to two addresses
// (127.0.0.1 / 127.0.0.2, both reaching the one relay through two UDP drop proxies); after the tunnel is up and
// carrying inner packets, the address in use is blackholed (drop, no RST). We time how long until inner packets
// round-trip again — Solomon's stall detection (~1-2 s) should notice the dead path, reconnect, and connectAnyOn's
// freezeOrder should deprioritise the frozen address and reach the live one.
//
// This is the Solomon counterpart to the sing-box urltest measurement (results/rivals/ip-block): a real IP block is
// a blackhole, under which a urltest group does not recover until its probe interval (~3 min); if Solomon recovers
// in seconds here, that is the IP-block recovery lead.
func TestIPBlockMultiAddrRecovery(t *testing.T) {
	env := newTestEnv(t, true, 0) // HTTPS/3 carrier
	// Two relay addresses on a shared port, both forwarding to the one relay through UDP drop proxies.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sharedPort := pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	pc.Close()
	a1 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), sharedPort)
	a2 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), sharedPort)
	p1 := startUDPDrop(t, a1, env.relayAddr)
	p2 := startUDPDrop(t, a2, env.relayAddr)

	restore := lookupNetIP
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{a1.Addr(), a2.Addr()}, nil
	}
	t.Cleanup(func() { lookupNetIP = restore })

	cfg := env.cfg
	cfg.Endpoint = net.JoinHostPort("relay.test", strconv.Itoa(int(a1.Port())))
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)

	client.mgr.endpointsMu.Lock()
	inUse := client.mgr.endpoint
	client.mgr.endpointsMu.Unlock()

	// Blackhole whichever address the tunnel is using.
	blocked := "127.0.0.1"
	if inUse.Addr() == a2.Addr() {
		p2.Block()
		blocked = "127.0.0.2"
	} else {
		p1.Block()
	}
	blockAt := time.Now()

	// Time to the first inner round-trip after the blackhole (recovery via the other address).
	var recovered time.Duration
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if roundTripWithin(ctx, client, env, 1*time.Second) {
			recovered = time.Since(blockAt)
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	client.mgr.endpointsMu.Lock()
	now := client.mgr.endpoint
	client.mgr.endpointsMu.Unlock()
	if recovered == 0 {
		t.Errorf("Solomon did NOT recover within 45 s after a blackhole of %s (endpoint still %v)", blocked, now)
	} else {
		t.Logf("RESULT ip-block-solomon recovered=%v after blackhole of %s; endpoint %v -> %v", recovered.Round(10*time.Millisecond), blocked, inUse, now)
	}
}

// TestIPBlockPinnedAlternateRecovery (R18 stealth / IP-block area 2, lab only): the 标准-mode path the shipped app
// actually takes — a NUMERIC primary endpoint (one ip:port literal, no DNS) plus one pinned alternate from the
// code's "ha" field (Config.AlternateEndpoints). This exercises the multi-pinned-IP change end to end in the core:
// parsePinnedAlternates -> mergeEndpoints -> m.endpoints -> the REL-A address race. Unlike
// TestIPBlockMultiAddrRecovery it overrides no DNS lookup, so it mirrors a 高安全/智能 (numeric-only) client too.
// n>=5; reports each recovery and the median.
//
//	cd core && go test ./wg -run '^TestIPBlockPinnedAlternateRecovery$' -count=1 -v -timeout 10m
func TestIPBlockPinnedAlternateRecovery(t *testing.T) {
	env := newTestEnv(t, true, 0) // HTTPS/3 carrier

	oneRun := func(t *testing.T) (time.Duration, bool) {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		sharedPort := pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		pc.Close()
		a1 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), sharedPort)
		a2 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), sharedPort)
		p1 := startUDPDrop(t, a1, env.relayAddr)
		p2 := startUDPDrop(t, a2, env.relayAddr)

		cfg := env.cfg
		// Numeric primary (no hostname => resolveOnReconnect stays false, no DNS at all) + one pinned alternate.
		cfg.Endpoint = a1.String()
		cfg.AlternateEndpoints = []string{a2.String()}
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		client := failoverOpen(t, ctx, cfg)
		assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)

		client.mgr.endpointsMu.Lock()
		inUse := client.mgr.endpoint
		got := len(client.mgr.endpoints)
		client.mgr.endpointsMu.Unlock()
		if got != 2 {
			t.Fatalf("core did not receive both endpoints: have %d, want 2", got)
		}

		if inUse.Addr() == a2.Addr() {
			p2.Block()
		} else {
			p1.Block()
		}
		blockAt := time.Now()
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			if roundTripWithin(ctx, client, env, 1*time.Second) {
				return time.Since(blockAt), true
			}
			time.Sleep(200 * time.Millisecond)
		}
		return 0, false
	}

	const runs = 5
	var got []time.Duration
	misses := 0
	for i := 0; i < runs; i++ {
		d, ok := oneRun(t)
		if !ok {
			misses++
			t.Errorf("run %d/%d: no recovery within 45 s", i+1, runs)
			continue
		}
		got = append(got, d)
		t.Logf("  pinned-alt run %d/%d: recovered in %v", i+1, runs, d.Round(10*time.Millisecond))
	}
	sort.Slice(got, func(a, b int) bool { return got[a] < got[b] })
	var median, lo, hi time.Duration
	if len(got) > 0 {
		median = got[len(got)/2]
		lo, hi = got[0], got[len(got)-1]
	}
	t.Logf("RESULT ip-block-solomon-pinned n=%d recovered=%d misses=%d median=%v min=%v max=%v",
		runs, len(got), misses, median.Round(10*time.Millisecond), lo.Round(10*time.Millisecond), hi.Round(10*time.Millisecond))
}
