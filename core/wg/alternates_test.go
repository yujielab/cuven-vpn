package wg

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestParseAlternateEndpoints(t *testing.T) {
	got := parseAlternateEndpoints([]string{
		"198.51.100.7:443", "relay.example:443", "198.51.100.7:443", "[fe80::1%en0]:443", "0.0.0.0:443",
		"198.51.100.8:0", "[2001:db8::2]:8443", "198.51.100.9", "[::ffff:198.51.100.10]:443", "198.51.100.11:443",
		"198.51.100.12:443",
	})
	want := []netip.AddrPort{
		netip.MustParseAddrPort("198.51.100.7:443"), netip.MustParseAddrPort("[2001:db8::2]:8443"),
		netip.MustParseAddrPort("198.51.100.10:443"), netip.MustParseAddrPort("198.51.100.11:443"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parseAlternateEndpoints = %v, want %v", got, want)
	}
}

// TestAlternateStateBoundsProbes: the alternates are dialed in at most one race per window.
func TestAlternateStateBoundsProbes(t *testing.T) {
	var s alternateState
	now := time.Now()
	if !s.take(now) {
		t.Fatal("the first race may not dial the alternates")
	}
	if s.take(now.Add(time.Second)) {
		t.Fatal("a race 1 s later dials the alternates again")
	}
	if s.take(now.Add(altMinGap * 3 / 4).Add(-time.Millisecond)) {
		t.Fatal("a race inside the shortest jittered window dials the alternates again")
	}
	if !s.take(now.Add(altMinGap * 5 / 4).Add(time.Millisecond)) {
		t.Fatal("a race after the longest jittered window may not dial the alternates")
	}
}

// altEnv is a relay reachable at two addresses on one port (127.0.0.1 and 127.0.0.2), each through a UDP proxy
// that can blackhole it, and a config with the first as the primary endpoint and the second as its alternate.
//
// The relay sends the alternate inside the tunnel (-alternate-endpoint, NegAlt) while relayAlternates holds it;
// a test sets relayAlternates to change what it sends.
type altEnv struct {
	*testEnv
	a1, a2          netip.AddrPort
	p1, p2          *udpDrop
	cfg             Config
	recoveryID      uint64
	relayAlternates atomic.Pointer[[cuventransport.MaxRelayAlternates]netip.AddrPort]
}

func newAltEnv(t *testing.T) *altEnv {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	pc.Close()
	e := &altEnv{
		a1: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		a2: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), port),
	}
	e.relayAlternates.Store(&[cuventransport.MaxRelayAlternates]netip.AddrPort{e.a2})
	saved := testRelayNegotiation
	testRelayNegotiation = cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegAlt),
		Extras: func(cuventransport.NegSet) cuventransport.RelayExtras {
			return cuventransport.RelayExtras{Alternates: *e.relayAlternates.Load()}
		}}
	env := newTestEnv(t, true, 0)
	testRelayNegotiation = saved
	e.testEnv = env
	e.p1 = startUDPDrop(t, e.a1, env.relayAddr)
	e.p2 = startUDPDrop(t, e.a2, env.relayAddr)
	e.cfg = env.cfg
	e.cfg.Endpoint = e.a1.String()
	e.cfg.AlternateEndpoints = []string{e.a2.String()}
	return e
}

func withAlternates(t *testing.T, on bool) {
	saved := alternatesOn.Load()
	EnableAlternateRelays(on)
	t.Cleanup(func() { EnableAlternateRelays(saved) })
}

func (e *altEnv) inUse(client *Tunnel) netip.AddrPort {
	client.mgr.endpointsMu.Lock()
	defer client.mgr.endpointsMu.Unlock()
	return client.mgr.endpoint
}

// recover measures until the server receives a packet from this recovery.
// Previous probes or warm-up traffic can still be in flight at the cut.
func (e *altEnv) recover(ctx context.Context, client *Tunnel, since time.Time, limit time.Duration) (time.Duration, bool) {
	deadline := time.Now().Add(limit)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	up := makeTestPacket("192.0.2.2", "198.51.100.8", 200)
	e.recoveryID++
	binary.BigEndian.PutUint64(up[len(up)-8:], e.recoveryID)
	_ = client.WritePacket(up)
	for time.Now().Before(deadline) {
		select {
		case got := <-e.server.tun.egress:
			if bytes.Equal(got, up) {
				return time.Since(since), true
			}
		case <-tick.C:
			_ = client.WritePacket(up)
		case <-ctx.Done():
			return 0, false
		}
	}
	return 0, false
}

// drain empties the relay side's received packets.
func (e *altEnv) drain() {
	for {
		select {
		case <-e.server.tun.egress:
		default:
			return
		}
	}
}

// TestAlternatesOffIsInert: with the switch off (the default) a profile's alternates are never used.
func TestAlternatesOffIsInert(t *testing.T) {
	withAlternates(t, false)
	e := newAltEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, e.cfg)
	assertPacketRoundTrip(t, ctx, client, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	if len(client.mgr.alt.addresses()) != 0 {
		t.Fatalf("alternates %v kept with the switch off", client.mgr.alt.addresses())
	}
	client.mgr.endpointsMu.Lock()
	has := slices.Contains(client.mgr.endpoints, e.a2)
	client.mgr.endpointsMu.Unlock()
	if has {
		t.Fatal("the alternate joined the primary's addresses")
	}
}

// TestAlternateRelayFailover: the primary address is blackholed mid-session (every packet both ways dropped, no
// ICMP, no RST). The session moves to the alternate, keeps its inner addresses, does not move back while the
// alternate works even after the primary returns (no flapping), and returns to the primary when the alternate in
// turn is blocked. While the primary answers, the alternate is never dialed.
func TestAlternateRelayFailover(t *testing.T) {
	withAlternates(t, true)
	e := newAltEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, e.cfg)
	assertPacketRoundTrip(t, ctx, client, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	if got := e.inUse(client); got != e.a1 {
		t.Fatalf("started on %v, want the primary %v", got, e.a1)
	}
	if n := client.mgr.alt.probes.Load(); n != 0 {
		t.Fatalf("the alternate was dialed %d times while the primary answered", n)
	}

	e.p1.Block()
	d, ok := e.recover(ctx, client, time.Now(), 45*time.Second)
	if !ok {
		t.Fatalf("no recovery within 45 s of the primary's block (in use %v)", e.inUse(client))
	}
	if got := e.inUse(client); got != e.a2 {
		t.Fatalf("recovered on %v, want the alternate %v", got, e.a2)
	}
	t.Logf("primary blocked: first inner round trip via the alternate after %v", d.Round(10*time.Millisecond))
	// The same inner addresses carry traffic on the alternate.
	assertPacketRoundTrip(t, ctx, client, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)

	// No flapping: the primary comes back, the session stays on the working alternate.
	e.p1.Unblock()
	for range 10 {
		if !roundTripWithin(ctx, client, e.testEnv, 2*time.Second) {
			t.Fatal("the alternate stopped carrying traffic after the primary came back")
		}
		time.Sleep(300 * time.Millisecond)
	}
	if got, moves := e.inUse(client), client.mgr.alt.moves.Load(); got != e.a2 || moves != 1 {
		t.Fatalf("after the primary came back: in use %v, moves %d; want %v and 1", got, moves, e.a2)
	}

	// The return rule: when the alternate in use fails, the next race tries the primary right behind it.
	probes := client.mgr.alt.probes.Load()
	e.p2.Block()
	// Even a late packet of the same size must not count as recovery.
	e.server.tun.egress <- makeTestPacket("192.0.2.2", "198.51.100.8", 200)
	if _, ok := e.recover(ctx, client, time.Now(), 45*time.Second); !ok {
		t.Fatalf("no recovery within 45 s of the alternate's block (in use %v)", e.inUse(client))
	}
	if got := e.inUse(client); got != e.a1 {
		t.Fatalf("after the alternate's block: in use %v, want the primary %v", got, e.a1)
	}
	t.Logf("alternate probes: %d before the return, %d after", probes, client.mgr.alt.probes.Load())
}

// TestAlternateRelayRecoveryTimes measures the IP-block cell in process: n blocks of the primary, each on a fresh
// tunnel with the client's default health settings, the time from the block to the first inner response via the
// alternate. Arm "alt" is 备用服务器地址 alone; arm "all" adds 封锁快速切换 (the 500 ms stall floor and the stall's TCP
// pre-dial). n is CUVEN_ALT_RUNS (default 3).
//
//	cd core && CUVEN_ALT_RUNS=10 go test ./wg -run '^TestAlternateRelayRecoveryTimes$' -count=1 -v
func TestAlternateRelayRecoveryTimes(t *testing.T) {
	if testing.Short() {
		t.Skip("measurement")
	}
	withAlternates(t, true)
	runs := 3
	if v, err := strconv.Atoi(os.Getenv("CUVEN_ALT_RUNS")); err == nil && v > 0 {
		runs = v
	}
	for _, arm := range []string{"alt", "all"} {
		t.Run(arm, func(t *testing.T) {
			if arm == "all" {
				savedFast, savedTCP := fastStall.Load(), stallTCPLeg.Load()
				EnableFastStall(true)
				EnableStallTCPLeg(true)
				t.Cleanup(func() { EnableFastStall(savedFast); EnableStallTCPLeg(savedTCP) })
			}
			var got []time.Duration
			for i := range runs {
				d, probes, ok := alternateRecoveryRun(t)
				if !ok {
					t.Errorf("run %d: no recovery within 45 s", i+1)
					continue
				}
				got = append(got, d)
				t.Logf("run %d/%d: %v (alternate probes %d)", i+1, runs, d.Round(time.Millisecond), probes)
			}
			sort.Slice(got, func(a, b int) bool { return got[a] < got[b] })
			if len(got) > 0 {
				t.Logf("RESULT ipblock arm=%s n=%d recovered=%d median=%v min=%v max=%v", arm, runs, len(got),
					got[len(got)/2].Round(time.Millisecond), got[0].Round(time.Millisecond), got[len(got)-1].Round(time.Millisecond))
			}
		})
	}
}

func alternateRecoveryRun(t *testing.T) (time.Duration, int64, bool) {
	e := newAltEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	client, err := open(ctx, e.cfg, 1280, defaultHealth)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, e.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	// Traffic is flowing when the block lands, as in the lab cell.
	for range 5 {
		roundTripWithin(ctx, client, e.testEnv, time.Second)
	}
	e.drain()
	e.p1.Block()
	d, ok := e.recover(ctx, client, time.Now(), 45*time.Second)
	return d, client.mgr.alt.probes.Load(), ok
}
