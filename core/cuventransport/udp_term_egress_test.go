package cuventransport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is a settable clock for udpTerm.now.
type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Unix(1_800_000_000, 0).UnixNano())
	return c
}
func (c *fakeClock) now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *fakeClock) advance(d time.Duration) { c.ns.Add(int64(d)) }

// testUDPTerm is a udpTerm whose own addresses are own, with loopback exempt (the test's servers) unless strict,
// a fake clock and no janitor.
func testUDPTerm(t *testing.T, strict bool, own ...string) (*udpTerm, *fakeClock, *RelayCounters) {
	t.Helper()
	egress := newEgressPolicy()
	egress.ownFunc = func() ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range own {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	if !strict {
		egress.allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	}
	counters := &RelayCounters{}
	u := newUDPTerm(egress, nil, counters)
	clock := newFakeClock()
	u.now = clock.now
	u.tick = 0
	return u, clock, counters
}

// TestUDPTermEgressDenies: every rule refuses its destinations, and public ones pass.
func TestUDPTermEgressDenies(t *testing.T) {
	u, _, _ := testUDPTerm(t, true, "203.0.113.9", "198.51.100.7", "2001:db8::9", "8.8.4.4")
	denied := map[string]string{
		"10.1.2.3:443":          "private",
		"172.16.0.1:443":        "private",
		"192.168.1.1:443":       "private",
		"[fd00::1]:443":         "private (ULA)",
		"10.66.66.2:443":        "WireGuard subnet",
		"[fd66:66::2]:443":      "WireGuard subnet",
		"127.0.0.1:443":         "loopback",
		"[::1]:443":             "loopback",
		"169.254.169.254:80":    "link-local (metadata)",
		"[fe80::1]:443":         "link-local",
		"224.0.0.251:443":       "multicast",
		"[ff02::1]:443":         "multicast",
		"255.255.255.255:443":   "broadcast",
		"0.0.0.0:443":           "unspecified",
		"100.64.0.1:443":        "shared address space",
		"192.0.2.1:443":         "documentation",
		"240.0.0.1:443":         "reserved",
		"[::ffff:10.0.0.1]:443": "IPv4-mapped private",
		"[64:ff9b::a00:1]:443":  "NAT64 of private",
		"[2002:7f00:1::1]:443":  "6to4 of loopback",
		"8.8.4.4:443":           "own address",
		"1.1.1.1:0":             "port 0",
		"1.1.1.1:19":            "chargen",
		"1.1.1.1:11211":         "memcached",
		"1.1.1.1:1900":          "SSDP",
		"1.1.1.1:161":           "SNMP",
		"1.1.1.1:389":           "CLDAP",
		"[2606:4700::1111]:17":  "qotd",
	}
	for dest, rule := range denied {
		if u.allowed(netip.MustParseAddrPort(dest)) {
			t.Errorf("%s allowed; want refused (%s)", dest, rule)
		}
	}
	for _, dest := range []string{"1.1.1.1:443", "1.1.1.1:53", "8.8.8.8:123", "[2606:4700::1111]:443",
		"[::ffff:1.1.1.1]:3478"} {
		if !u.allowed(netip.MustParseAddrPort(dest)) {
			t.Errorf("%s refused; want allowed", dest)
		}
	}
	// Fail closed: with the host's addresses unreadable, nothing is allowed.
	u2, _, _ := testUDPTerm(t, true)
	u2.egress.ownFunc = func() ([]netip.Addr, error) { return nil, errHostAddresses }
	if u2.allowed(netip.MustParseAddrPort("1.1.1.1:443")) {
		t.Error("allowed with the host's addresses unreadable")
	}
}

// TestUDPTermLabExemption: the lab exemption (EgressAllow) admits its prefixes, own address and private included,
// but not the blocked ports; addresses outside it keep every rule.
func TestUDPTermLabExemption(t *testing.T) {
	u, _, counters := testUDPTerm(t, true, "10.9.0.1")
	u.egress.allow = []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}
	if !u.allowed(netip.MustParseAddrPort("10.9.0.1:5201")) {
		t.Error("exempt own address refused")
	}
	if u.allowed(netip.MustParseAddrPort("10.9.0.1:11211")) {
		t.Error("exempt prefix allowed a blocked port")
	}
	if u.allowed(netip.MustParseAddrPort("10.9.1.1:5201")) {
		t.Error("address outside the exemption allowed")
	}
	if _, err := u.newSession().open(netip.MustParseAddrPort("10.9.1.1:5201")); !errors.Is(err, errUDPTermProhibited) {
		t.Fatalf("open: %v, want errUDPTermProhibited", err)
	}
	if counters.UDPTermRefused.Load() != 1 {
		t.Errorf("udp_term_refused %d, want 1", counters.UDPTermRefused.Load())
	}
}

// udpServer is a loopback UDP server; reply decides how many copies of each datagram it sends back (0: silent).
type udpServer struct {
	conn     *net.UDPConn
	received atomic.Int64
}

func startUDPServer(t *testing.T, replies int) *udpServer {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &udpServer{conn: conn}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			s.received.Add(1)
			for range replies {
				conn.WriteToUDPAddrPort(buf[:n], from)
			}
		}
	}()
	return s
}

func (s *udpServer) addr() netip.AddrPort { return s.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

// replyCounter counts delivered replies.
type replyCounter struct {
	n  atomic.Int64
	ch chan struct{}
}

func newReplyCounter() *replyCounter { return &replyCounter{ch: make(chan struct{}, 1<<16)} }
func (r *replyCounter) deliver(b []byte) {
	r.n.Add(1)
	select {
	case r.ch <- struct{}{}:
	default:
	}
}

// openReading opens a flow and reads its replies into a replyCounter until the flow closes.
func openReading(t *testing.T, s *udpTermSession, dst netip.AddrPort) (*udpTermFlow, *replyCounter) {
	t.Helper()
	f, err := s.open(dst)
	if err != nil {
		t.Fatal(err)
	}
	r := newReplyCounter()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := f.ReadFromDestination(buf)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					panic(err)
				}
				return
			}
			r.deliver(buf[:n])
		}
	}()
	return f, r
}

// sent reports whether WriteToDestination sent payload.
func sent(f *udpTermFlow, payload []byte) bool {
	ok, _ := f.send(payload)
	return ok
}

func (r *replyCounter) wait(t *testing.T, n int64) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for r.n.Load() < n {
		select {
		case <-r.ch:
		case <-deadline:
			t.Fatalf("%d replies, want %d", r.n.Load(), n)
		}
	}
}

// TestUDPTermFlowRoundTrip: an admitted flow's datagrams reach the destination and its replies come back.
func TestUDPTermFlowRoundTrip(t *testing.T) {
	u, _, counters := testUDPTerm(t, false)
	echo := startUDPServer(t, 1)
	s := u.newSession()
	defer s.close()
	f, replies := openReading(t, s, echo.addr())
	for range 10 {
		if !sent(f, []byte("ping")) {
			t.Fatal("send dropped")
		}
	}
	replies.wait(t, 10)
	if counters.UDPTermFlows.Load() != 1 || counters.UDPTermDroppedUp.Load() != 0 || counters.UDPTermDroppedDown.Load() != 0 {
		t.Errorf("counters %v", counters.Snapshot())
	}
}

// TestUDPTermFlowCaps: a session's open flows and rate of new flows are capped (refusals take nothing), the relay's
// open flows too, and another session's flows are unaffected.
func TestUDPTermFlowCaps(t *testing.T) {
	u, clock, counters := testUDPTerm(t, false)
	u.limits.maxFlows = 8
	u.limits.newFlows = sourceLimit{rate: 2, burst: 4}
	u.limits.maxFlowsTotal = 12
	dest := startUDPServer(t, 0).addr()
	abuser, victim := u.newSession(), u.newSession()
	defer abuser.close()
	defer victim.close()
	open := func(s *udpTermSession) error { _, err := s.open(dest); return err }

	// Burst of 4, then the rate.
	for i := range 4 {
		if err := open(abuser); err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
	}
	if err := open(abuser); !errors.Is(err, errUDPTermLimit) {
		t.Fatalf("fifth flow within the burst: %v, want errUDPTermLimit", err)
	}
	// The victim's new-flow bucket is its own.
	if err := open(victim); err != nil {
		t.Fatalf("victim: %v", err)
	}
	// Open-flow cap: 8 per session, whatever the rate.
	for range 10 {
		clock.advance(time.Second)
		open(abuser)
	}
	if got := abuser.openFlows(); got != 8 {
		t.Fatalf("abuser holds %d flows, want 8", got)
	}
	// Relay-wide cap: 12 - 9 open = 3 more.
	for i := range 3 {
		if err := open(victim); err != nil {
			t.Fatalf("victim flow %d: %v", i, err)
		}
	}
	if err := open(victim); !errors.Is(err, errUDPTermLimit) {
		t.Fatalf("past the relay-wide cap: %v", err)
	}
	if got := u.flows.Load(); got != 12 {
		t.Errorf("relay-wide flows %d, want 12", got)
	}
	if counters.UDPTermFlowLimited.Load() == 0 {
		t.Error("udp_term_flow_limited not counted")
	}
	abuser.close()
	if got := u.flows.Load(); got != 4 {
		t.Errorf("relay-wide flows %d after the abuser's session ended, want 4", got)
	}
	if err := open(victim); err != nil {
		t.Errorf("victim after the abuser left: %v", err)
	}
}

// TestUDPTermFloodIsolation: one session flooding past its packet and byte caps has its own datagrams dropped and
// counted, without blocking; another session's flow keeps its round trips.
func TestUDPTermFloodIsolation(t *testing.T) {
	u, _, counters := testUDPTerm(t, false)
	u.now = time.Now // real token refill for this one
	u.limits.packets = sourceLimit{rate: 1000, burst: 200}
	u.limits.bytes = sourceLimit{rate: 1 << 20, burst: 256 << 10}
	sink := startUDPServer(t, 0)
	echo := startUDPServer(t, 1)
	abuser, victim := u.newSession(), u.newSession()
	defer abuser.close()
	defer victim.close()

	flood, err := abuser.open(sink.addr())
	if err != nil {
		t.Fatal(err)
	}
	vflow, vreplies := openReading(t, victim, echo.addr())
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var sentN, dropped atomic.Int64
	// The abuser's bound counts from its first datagram.
	start := time.Now()
	wg.Add(1)
	go func() {
		defer wg.Done()
		payload := make([]byte, 1200)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if sent(flood, payload) {
				sentN.Add(1)
			} else {
				dropped.Add(1)
			}
		}
	}()
	// The victim's round trips must run while the abuser is past its caps. On a fast runner they used to finish
	// before the flooder had spent its burst, so nothing was dropped (CI run 48336679389).
	for deadline := time.Now().Add(5 * time.Second); dropped.Load() == 0; {
		if time.Now().After(deadline) {
			close(stop)
			wg.Wait()
			t.Fatalf("abuser never past its caps: sent %d", sentN.Load())
		}
		time.Sleep(time.Millisecond)
	}
	for i := range 200 {
		if !sent(vflow, []byte("rtt")) {
			t.Fatalf("victim datagram %d dropped", i)
		}
		vreplies.wait(t, int64(i+1))
	}
	close(stop)
	wg.Wait()
	elapsed := time.Since(start)
	// The abuser got at most its burst plus its rate (the unanswered guard also stops it at 1024 without replies).
	if max := int64(200 + 1000*elapsed.Seconds() + 50); sentN.Load() > max {
		t.Errorf("abuser sent %d in %v, want at most %d", sentN.Load(), elapsed, max)
	}
	if dropped.Load() == 0 || counters.UDPTermDroppedUp.Load() != uint64(dropped.Load()) {
		t.Errorf("dropped %d, udp_term_dropped_up %d", dropped.Load(), counters.UDPTermDroppedUp.Load())
	}
	if echo.received.Load() != 200 {
		t.Errorf("victim's destination got %d, want 200", echo.received.Load())
	}
}

// TestUDPTermUnansweredGuard: a flow sends at most limits.unanswered datagrams without a reply in between; a
// reply opens it again.
func TestUDPTermUnansweredGuard(t *testing.T) {
	u, _, counters := testUDPTerm(t, false)
	u.limits.unanswered = 16
	silent := startUDPServer(t, 0)
	s := u.newSession()
	defer s.close()
	f, err := s.open(silent.addr())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 16 {
		if !sent(f, []byte{byte(i)}) {
			t.Fatalf("datagram %d dropped", i)
		}
	}
	if sent(f, []byte("x")) {
		t.Fatal("17th unanswered datagram sent")
	}
	if counters.UDPTermDroppedUp.Load() != 1 {
		t.Errorf("udp_term_dropped_up %d, want 1", counters.UDPTermDroppedUp.Load())
	}
	if !f.reply(10) {
		t.Fatal("reply refused")
	}
	if !sent(f, []byte("x")) {
		t.Fatal("datagram after a reply dropped")
	}
}

// TestUDPTermReplyRatio: one request cannot draw more than replySlack + replyRatio replies (an amplifier answering
// with a burst), and the excess is counted.
func TestUDPTermReplyRatio(t *testing.T) {
	u, _, counters := testUDPTerm(t, false)
	u.limits.replyRatio, u.limits.replySlack = 4, 8
	amplifier := startUDPServer(t, 50)
	s := u.newSession()
	defer s.close()
	f, replies := openReading(t, s, amplifier.addr())
	sent(f, []byte("q"))
	replies.wait(t, 12)
	deadline := time.Now().Add(5 * time.Second)
	for replies.n.Load()+int64(counters.UDPTermDroppedDown.Load()) < 50 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := replies.n.Load(); got != 12 {
		t.Errorf("%d replies delivered, want 12 (8 + 4×1)", got)
	}
	if got := counters.UDPTermDroppedDown.Load(); got != 38 {
		t.Errorf("udp_term_dropped_down %d, want 38", got)
	}
}

// TestUDPTermOversizeReply: a reply larger than maxDatagram is dropped.
func TestUDPTermOversizeReply(t *testing.T) {
	u, _, counters := testUDPTerm(t, false)
	u.limits.maxDatagram = 100
	echo := startUDPServer(t, 1)
	s := u.newSession()
	defer s.close()
	f, replies := openReading(t, s, echo.addr())
	sent(f, make([]byte, 101))
	sent(f, make([]byte, 100))
	replies.wait(t, 1)
	deadline := time.Now().Add(5 * time.Second)
	for counters.UDPTermDroppedDown.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if counters.UDPTermDroppedDown.Load() != 1 || replies.n.Load() != 1 {
		t.Errorf("delivered %d, dropped %d; want 1 and 1", replies.n.Load(), counters.UDPTermDroppedDown.Load())
	}
}

// TestUDPTermIdleReap: a flow without replies closes after limits.idle, one with replies after limits.replied, and
// activity keeps a flow open.
func TestUDPTermIdleReap(t *testing.T) {
	u, clock, counters := testUDPTerm(t, false)
	echo := startUDPServer(t, 1)
	silent := startUDPServer(t, 0)
	s := u.newSession()
	defer s.close()
	answered, replies := openReading(t, s, echo.addr())
	quiet, err := s.open(silent.addr())
	if err != nil {
		t.Fatal(err)
	}
	busy, err := s.open(silent.addr())
	if err != nil {
		t.Fatal(err)
	}
	sent(answered, []byte("hi"))
	replies.wait(t, 1)
	sent(quiet, []byte("hi"))

	for range 5 {
		clock.advance(7 * time.Second)
		sent(busy, []byte("tick"))
		s.reap(clock.now())
	}
	// 35 s: quiet (30 s) is gone; answered (120 s) and busy (active) remain.
	if sent(quiet, []byte("x")) {
		t.Error("idle flow still sends")
	}
	if !sent(busy, []byte("x")) || s.openFlows() != 2 {
		t.Fatalf("open flows %d, want 2", s.openFlows())
	}
	clock.advance(90 * time.Second)
	sent(busy, []byte("x"))
	if n := s.reap(clock.now()); n != 1 || sent(answered, []byte("x")) {
		t.Errorf("reaped %d at 125 s, want the answered flow", n)
	}
	if counters.UDPTermIdleReaped.Load() != 2 || u.flows.Load() != 1 {
		t.Errorf("udp_term_idle_reaped %d, relay flows %d; want 2 and 1", counters.UDPTermIdleReaped.Load(), u.flows.Load())
	}
}

// TestUDPTermJanitor: with a real clock and tick the session's janitor reaps idle flows on its own, and stops when
// the session ends.
func TestUDPTermJanitor(t *testing.T) {
	u, _, _ := testUDPTerm(t, false)
	u.now = time.Now
	u.tick = 10 * time.Millisecond
	u.limits.idle = 50 * time.Millisecond
	s := u.newSession()
	if _, err := s.open(startUDPServer(t, 0).addr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.openFlows() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("idle flow not reaped")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.close()
	s.close()
}

// TestUDPTermSessionEnd: closing a session closes every flow (their readers return net.ErrClosed, the relay's count
// drops) and refuses new ones.
func TestUDPTermSessionEnd(t *testing.T) {
	u, _, _ := testUDPTerm(t, false)
	echo := startUDPServer(t, 1)
	s := u.newSession()
	var flows []*udpTermFlow
	readers := make(chan error, 20)
	for range 20 {
		f, err := s.open(echo.addr())
		if err != nil {
			t.Fatal(err)
		}
		flows = append(flows, f)
		go func() {
			buf := make([]byte, 1500)
			for {
				if _, err := f.ReadFromDestination(buf); err != nil {
					readers <- err
					return
				}
			}
		}()
		sent(f, []byte("x"))
	}
	if u.flows.Load() != 20 {
		t.Fatalf("relay flows %d, want 20", u.flows.Load())
	}
	s.close()
	if u.flows.Load() != 0 || s.openFlows() != 0 {
		t.Fatalf("after close: relay flows %d, session flows %d", u.flows.Load(), s.openFlows())
	}
	for range 20 {
		select {
		case err := <-readers:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("reader ended with %v, want net.ErrClosed", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a reader did not return after the session ended")
		}
	}
	for _, f := range flows {
		if err := f.WriteToDestination([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write after close: %v", err)
		}
		if _, err := f.conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("socket still open: %v", err)
		}
		if f.Close() != nil {
			t.Fatal("second Close failed")
		}
	}
	if u.flows.Load() != 0 {
		t.Fatalf("relay flows %d after double close", u.flows.Load())
	}
	if _, err := s.open(echo.addr()); !errors.Is(err, errUDPTermClosed) {
		t.Fatalf("open after close: %v", err)
	}
}

// carrierSession is a UDPTermSession for tests.
type carrierSession struct {
	id   uint64
	done chan struct{}
}

func (c *carrierSession) ID() uint64            { return c.id }
func (c *carrierSession) Done() <-chan struct{} { return c.done }

// TestUDPTermEgressInterface: Open keeps one state per carrier session (caps count across its flows), returns the
// exported error classes, and reaps every flow when the session's Done closes.
func TestUDPTermEgressInterface(t *testing.T) {
	u, _, _ := testUDPTerm(t, false)
	u.limits.maxFlows = 2
	var egress UDPTermEgress = u
	echo := startUDPServer(t, 1)
	a := &carrierSession{id: 1, done: make(chan struct{})}
	b := &carrierSession{id: 2, done: make(chan struct{})}
	ctx := context.Background()
	fa, err := egress.Open(ctx, a, echo.addr())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := egress.Open(ctx, a, echo.addr()); err != nil {
		t.Fatal(err)
	}
	if _, err := egress.Open(ctx, a, echo.addr()); !errors.Is(err, ErrUDPTermLimit) {
		t.Fatalf("third flow of a: %v, want ErrUDPTermLimit", err)
	}
	if _, err := egress.Open(ctx, b, netip.MustParseAddrPort("10.0.0.1:443")); !errors.Is(err, ErrUDPTermPolicy) {
		t.Fatalf("private destination: %v, want ErrUDPTermPolicy", err)
	}
	fb, err := egress.Open(ctx, b, echo.addr())
	if err != nil {
		t.Fatalf("b's flow: %v", err)
	}
	if err := fa.WriteToDestination([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	if n, err := fa.ReadFromDestination(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
	close(a.done)
	deadline := time.Now().Add(5 * time.Second)
	for u.flows.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("relay flows %d after a ended, want 1 (b's)", u.flows.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := fa.WriteToDestination([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a's flow after a ended: %v", err)
	}
	if _, err := egress.Open(ctx, a, echo.addr()); err == nil {
		t.Fatal("Open for an ended session succeeded")
	}
	if err := fb.WriteToDestination([]byte("x")); err != nil {
		t.Fatalf("b's flow after a ended: %v", err)
	}
	close(b.done)
	for u.flows.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("b's flow not reaped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.sessions) != 0 {
		t.Errorf("%d sessions kept after they ended", len(u.sessions))
	}
}

// TestUDPTermConcurrent exercises send, read, reap and close at once (for -race).
func TestUDPTermConcurrent(t *testing.T) {
	u, _, _ := testUDPTerm(t, false)
	u.now = time.Now
	echo := startUDPServer(t, 1)
	var wg sync.WaitGroup
	for range 4 {
		s := u.newSession()
		wg.Add(1)
		go func() {
			defer wg.Done()
			var flows []*udpTermFlow
			for range 8 {
				f, _ := openReading(t, s, echo.addr())
				flows = append(flows, f)
			}
			for i := range 200 {
				sent(flows[i%len(flows)], []byte("x"))
				if i%50 == 0 {
					s.reap(time.Now())
				}
			}
			s.close()
		}()
	}
	wg.Wait()
	if u.flows.Load() != 0 {
		t.Errorf("relay flows %d after every session ended", u.flows.Load())
	}
}

// TestUDPTermHubOffByDefault: a relay serves UDP-TERM only when it offers utm and serves trm (a loopback upstream);
// otherwise it withdraws utm from its offer.
func TestUDPTermHubOffByDefault(t *testing.T) {
	ring, err := NewKeyRing([][]byte{bytes.Repeat([]byte{7}, KeySize)})
	if err != nil {
		t.Fatal(err)
	}
	loop := RelayConfig{Upstream: netip.MustParseAddrPort("127.0.0.1:51820"), MaxPeers: 4}
	if h := newRelayHub(ring, loop, HTTPS3Options{}, false); h.udpTerm != nil || h.negotiation.Offer.Has(NegUtm) {
		t.Fatal("UDP-TERM on by default")
	}
	both := loop
	both.Negotiation.Offer = NegSetOf(NegTrm, NegUtm)
	if h := newRelayHub(ring, both, HTTPS3Options{}, false); h.udpTerm == nil || !h.negotiation.Offer.Has(NegUtm) {
		t.Fatal("no UDP-TERM with trm and utm offered on a loopback upstream")
	}
	utmOnly := loop
	utmOnly.Negotiation.Offer = NegSetOf(NegUtm)
	if h := newRelayHub(ring, utmOnly, HTTPS3Options{}, false); h.udpTerm != nil || h.negotiation.Offer.Has(NegUtm) {
		t.Fatal("UDP-TERM without trm")
	}
	remote := both
	remote.Upstream = netip.MustParseAddrPort("192.0.2.1:51820")
	if h := newRelayHub(ring, remote, HTTPS3Options{}, false); h.udpTerm != nil || h.negotiation.Offer.Has(NegUtm) {
		t.Fatal("UDP-TERM with a remote upstream")
	}
}
