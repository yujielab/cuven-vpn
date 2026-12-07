package mobile

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/doh/dohtest"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
	"golang.org/x/net/dns/dnsmessage"
)

// Time to the first DNS answer (TTFA) after a connect, a reconnect and a protocol switch, through a tunnel with a
// round-trip time. A reconnect or a switch is a new engine on a new relay session: the relay's NAT has no state for
// the old DoH connection, so its segments are dropped silently (a conntrack INVALID drop), as a real exit does.

// rttTunnel is a packetTunnel to a test peer with a one-way delay each way. With fresh set, the peer only takes TCP
// segments of connections that started (SYN) on this tunnel.
type rttTunnel struct {
	peer   *tunneltest.Peer
	oneWay time.Duration
	fresh  bool
	in     chan rttPacket
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	syn    map[uint16]bool
}

type rttPacket struct {
	b   []byte
	due time.Time
}

func newRTTTunnel(peer *tunneltest.Peer, rtt time.Duration, fresh bool) *rttTunnel {
	t := &rttTunnel{peer: peer, oneWay: rtt / 2, fresh: fresh, in: make(chan rttPacket, 1024), closed: make(chan struct{}),
		syn: map[uint16]bool{}}
	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-t.closed; cancel() }()
		for {
			p := peer.ReadPacket(ctx)
			if p == nil {
				return
			}
			select {
			case t.in <- rttPacket{b: p, due: time.Now().Add(t.oneWay)}:
			case <-t.closed:
				return
			}
		}
	}()
	return t
}

func (t *rttTunnel) WritePacket(packet []byte) error {
	if t.fresh && len(packet) >= 40 && packet[0]>>4 == 4 && packet[9] == 6 {
		ihl := int(packet[0]&0x0f) * 4
		port := binary.BigEndian.Uint16(packet[ihl:])
		t.mu.Lock()
		if packet[ihl+13]&0x02 != 0 {
			t.syn[port] = true
		}
		known := t.syn[port]
		t.mu.Unlock()
		if !known {
			return nil // the relay has no NAT state for it
		}
	}
	p := append([]byte(nil), packet...)
	time.AfterFunc(t.oneWay, func() {
		select {
		case <-t.closed:
		default:
			t.peer.Inject(p)
		}
	})
	return nil
}

func (t *rttTunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case p := <-t.in:
		if d := time.Until(p.due); d > 0 {
			time.Sleep(d)
		}
		return p.b, nil
	case <-ctx.Done():
		return nil, io.EOF
	case <-t.closed:
		return nil, io.EOF
	}
}

func (*rttTunnel) TryReadPacket() []byte { return nil }
func (t *rttTunnel) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

// ttfaRig is a resolver over a sequence of engines, each on its own relay (peer).
type ttfaRig struct {
	t       testing.TB
	rtt     time.Duration
	res     *Resolver
	engine  *Engine
	answers chan []byte
	nextID  atomic.Uint32
	plain   *atomic.Int64 // queries the current relay's plain server got
}

func newTTFARig(t testing.TB, rtt time.Duration, config string) *ttfaRig {
	t.Helper()
	pool, _ := dohtest.Cert(t)
	saved := resolverRootCAs
	resolverRootCAs = pool
	t.Cleanup(func() { resolverRootCAs = saved })
	res, err := NewResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(res.Close)
	rig := &ttfaRig{t: t, rtt: rtt, res: res, answers: make(chan []byte, 64)}
	go func() {
		for {
			batch, err := res.ReadBatch()
			if err != nil {
				return
			}
			for len(batch) >= 2 {
				n := int(binary.BigEndian.Uint16(batch))
				rig.answers <- append([]byte(nil), batch[2:2+n]...)
				batch = batch[2+n:]
			}
		}
	}()
	return rig
}

// connect starts a new engine on a new relay and attaches the resolver to it (attachFirst: before the engine starts,
// as the extension may do while the tunnel handshakes); the previous engine stops.
func (rig *ttfaRig) connect(attachFirst bool) {
	t := rig.t
	peer := tunneltest.NewPeer(t, dohServer, plainDNS)
	dohtest.Serve(t, peer, dohServer, answerA)
	rig.plain = dohtest.ServePlain(t, peer, plainDNS, answerA)
	tun := newRTTTunnel(peer, rig.rtt, true)
	t.Cleanup(func() { tun.Close() })
	e := NewEngine()
	if err := e.SetResolverAddresses(resR4.String(), ""); err != nil {
		t.Fatal(err)
	}
	old := rig.engine
	rig.engine = e
	if attachFirst {
		rig.res.Attach(e)
	}
	open := func(context.Context) (packetTunnel, io.Closer, error) {
		time.Sleep(rig.rtt) // the tunnel's own handshake
		return tun, nil, nil
	}
	if err := e.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Stop)
	if !attachFirst {
		rig.res.Attach(e)
	}
	go func() {
		for {
			if _, err := e.ReadBatch(); err != nil {
				return
			}
		}
	}()
	if old != nil {
		old.Stop()
	}
}

// ask sends one query for a name never asked before and returns the time to its answer (wait when none came).
func (rig *ttfaRig) ask(wait time.Duration) (time.Duration, bool) {
	id := uint16(rig.nextID.Add(1))
	name := fmt.Sprintf("n%d.example.com.", id)
	packet := appendTestUDP(netip.AddrPortFrom(deviceAddr, 50000+id%10000), netip.AddrPortFrom(resR4, 53), dnsQuery(rig.t, id, name))
	start := time.Now()
	_ = rig.engine.WriteBatch(encodeTestBatch(packet))
	deadline := time.After(wait)
	for {
		select {
		case a := <-rig.answers:
			var p dnsmessage.Parser
			h, err := p.Start(a[udpPayloadOffset(a):])
			if err != nil || h.ID != id {
				continue
			}
			return time.Since(start), h.RCode == dnsmessage.RCodeSuccess
		case <-deadline:
			return wait, false
		}
	}
}

const ttfaConfig = `{"stage":"serve","mode":"standard","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],` +
	`"r4":"198.19.255.53","local4":"10.7.0.2","mtu":1280}`

// TestSwitchRedialsDoH: after a switch to a new relay, the first query is answered within a few round trips; the
// DoH connection made through the old relay is not trusted (it used to hold the first query for the 4 s exchange
// timeout, then answer SERVFAIL).
func TestSwitchRedialsDoH(t *testing.T) {
	rig := newTTFARig(t, 40*time.Millisecond, ttfaConfig)
	rig.connect(false)
	if d, ok := rig.ask(5 * time.Second); !ok {
		t.Fatalf("first session: no answer after %v", d)
	}
	rig.connect(false)
	if d, ok := rig.ask(5 * time.Second); !ok || d > 1500*time.Millisecond {
		t.Fatalf("after the switch: answer ok=%v after %v", ok, d)
	}
}

// TestSwitchDuringDial: a switch while a DoH dial through the old relay is still in flight (the race's second
// connection, dialing since the last query). The reset cancels that dial; it used to complete afterwards and leave a
// dead connection that held the next query for the dial or exchange timeout (about 1 in 7 switches).
func TestSwitchDuringDial(t *testing.T) {
	rtt := 60 * time.Millisecond
	for i := range 25 {
		rig := newTTFARig(t, rtt, ttfaConfig[:len(ttfaConfig)-1]+`,"plain":"192.0.2.53","coldPlain":true}`)
		rig.connect(false)
		rig.ask(5 * time.Second)
		rig.connect(true)
		time.Sleep(5 * rtt)
		if d, ok := rig.ask(5 * time.Second); !ok || d > 10*rtt {
			t.Fatalf("switch %d: answer ok=%v after %v (RTT %v)", i, ok, d, rtt)
		}
		rig.res.Close()
		rig.engine.Stop()
	}
}

// TestAttachBeforeStartPrewarms: a resolver attached while the engine still handshakes dials DoH as soon as the
// engine runs, so the first query does not wait for a TCP retransmission of a SYN sent into a stopped engine.
func TestAttachBeforeStartPrewarms(t *testing.T) {
	rig := newTTFARig(t, 40*time.Millisecond, ttfaConfig)
	rig.connect(true)
	time.Sleep(300 * time.Millisecond) // the device asks a moment later
	if d, ok := rig.ask(5 * time.Second); !ok || d > rig.rtt+50*time.Millisecond {
		t.Fatalf("answer ok=%v after %v (RTT %v)", ok, d, rig.rtt)
	}
}

// TestColdPlain: with "coldPlain" (标准), the first query after a connect is also asked of the plain server inside
// the tunnel while DoH dials, and answers in about one round trip; once DoH is warm, plain is no longer asked.
func TestColdPlain(t *testing.T) {
	rtt := 60 * time.Millisecond
	rig := newTTFARig(t, rtt, ttfaConfig[:len(ttfaConfig)-1]+`,"plain":"192.0.2.53","coldPlain":true}`)
	rig.connect(false)
	if d, ok := rig.ask(5 * time.Second); !ok || d > 2*rtt {
		t.Fatalf("cold: answer ok=%v after %v (RTT %v)", ok, d, rtt)
	}
	time.Sleep(4 * rtt) // DoH finishes dialing
	before := rig.plain.Load()
	if d, ok := rig.ask(5 * time.Second); !ok || d > 2*rtt {
		t.Fatalf("warm: answer ok=%v after %v", ok, d)
	}
	if n := rig.plain.Load() - before; n != 0 {
		t.Fatalf("plain asked %d times with DoH warm", n)
	}
	if !containsCount(rig.res.StatsJSON(), `"ColdPlain":1`) {
		t.Fatalf("stats %s", rig.res.StatsJSON())
	}
	if _, err := NewResolver(`{"stage":"serve","mode":"smart","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","coldPlain":true}`); err == nil {
		t.Fatal("coldPlain accepted in a strict mode")
	}
}

func containsCount(s, sub string) bool { return strings.Contains(s, sub) }

// TestTTFA measures TTFA (CUVEN_TTFA=1; CUVEN_TTFA_N rounds, default 20) and logs p50/p95 per scenario.
func TestTTFA(t *testing.T) {
	if os.Getenv("CUVEN_TTFA") == "" {
		t.Skip("measurement: set CUVEN_TTFA=1")
	}
	n := 20
	if v := os.Getenv("CUVEN_TTFA_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	rtt := 100 * time.Millisecond
	config := ttfaConfig
	if extra := os.Getenv("CUVEN_TTFA_CONFIG"); extra != "" {
		config = config[:len(config)-1] + "," + extra + "}"
	}
	scenarios := []struct {
		name string
		run  func(rig *ttfaRig) (time.Duration, bool)
	}{
		{"connect (attach after start, ask at once)", func(rig *ttfaRig) (time.Duration, bool) {
			rig.connect(false)
			return rig.ask(10 * time.Second)
		}},
		{"connect (attach during handshake, ask 300 ms later)", func(rig *ttfaRig) (time.Duration, bool) {
			rig.connect(true)
			time.Sleep(300 * time.Millisecond)
			return rig.ask(10 * time.Second)
		}},
		{"warm (DoH connected, new name)", func(rig *ttfaRig) (time.Duration, bool) {
			rig.connect(false)
			rig.ask(10 * time.Second)
			time.Sleep(3 * rtt)
			return rig.ask(10 * time.Second)
		}},
		{"reconnect/switch (new relay, ask at once)", func(rig *ttfaRig) (time.Duration, bool) {
			rig.connect(false)
			rig.ask(10 * time.Second)
			rig.connect(false)
			return rig.ask(10 * time.Second)
		}},
		{"reconnect/switch (new relay, ask 300 ms later)", func(rig *ttfaRig) (time.Duration, bool) {
			rig.connect(false)
			rig.ask(10 * time.Second)
			rig.connect(true)
			time.Sleep(300 * time.Millisecond)
			return rig.ask(10 * time.Second)
		}},
	}
	for _, sc := range scenarios {
		var ds []time.Duration
		fails := 0
		for range n {
			rig := newTTFARig(t, rtt, config)
			d, ok := sc.run(rig)
			if !ok {
				fails++
			}
			ds = append(ds, d)
			rig.res.Close()
			if rig.engine != nil {
				rig.engine.Stop()
			}
		}
		if out := os.Getenv("CUVEN_TTFA_OUT"); out != "" {
			if f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				for _, d := range ds {
					fmt.Fprintf(f, "%s\t%d\n", sc.name, d.Microseconds())
				}
				f.Close()
			}
		}
		slices.Sort(ds)
		t.Logf("TTFA %-52s RTT %v n=%d p50=%4dms p95=%4dms max=%4dms failed=%d", sc.name, rtt, n,
			ds[n/2].Milliseconds(), ds[(n*95+99)/100-1].Milliseconds(), ds[n-1].Milliseconds(), fails)
	}
}
