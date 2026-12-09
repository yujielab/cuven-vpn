package rometest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/romeclient"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// The UDP lab (in-process emulation, not the field lab): the product's Rome client (core/romeclient) and the relay
// of this package talk across an emulated link (rate, one-way delay, drop-tail queue, random loss) on loopback, and
// a UDP flow or an inner QUIC download crosses the tunnel. Every number these tests log is from this emulation: the
// link is a goroutine with timers, both ends and the origin share one process and its scheduler.

// linkSpec is one emulated path, the same in both directions.
type linkSpec struct {
	mbps  float64       // line rate; 0 is unlimited
	delay time.Duration // one way
	queue time.Duration // drop-tail queue, as time at the line rate
	loss  float64       // random loss per datagram, each direction
	mtu   int           // largest datagram carried; 0 is any
	seed  uint64        // the loss draws' seed (up = seed, down = seed+1); 0 is 1
}

func (l linkSpec) String() string {
	return fmt.Sprintf("%g Mbit/s, %v one way, %g %% loss", l.mbps, l.delay, l.loss*100)
}

// labPath is the field lab's speed cell: 20 Mbit/s and an 80 ms round trip.
func labPath(loss float64) linkSpec {
	return linkSpec{mbps: 20, delay: 40 * time.Millisecond, queue: 100 * time.Millisecond, loss: loss}
}

// shaper is one direction of the link.
type shaper struct {
	spec linkSpec
	out  func([]byte)

	mu    sync.Mutex
	rng   *rand.Rand
	free  time.Time // when the line is free again
	q     []shaped
	wake  chan struct{}
	stats dirStats
}

type shaped struct {
	due time.Time
	b   []byte
}

// dirStats counts what one direction carried.
type dirStats struct {
	packets, bytes       uint64
	lost, tail, oversize uint64
	sizes                [6]uint64 // <100, <400, <800, <1200, <1300, more
}

func newShaper(spec linkSpec, seed uint64, out func([]byte)) *shaper {
	s := &shaper{spec: spec, out: out, rng: rand.New(rand.NewPCG(seed, 7)), wake: make(chan struct{}, 1)}
	go s.run()
	return s
}

func (s *shaper) send(b []byte) {
	now := time.Now()
	s.mu.Lock()
	if s.spec.mtu > 0 && len(b) > s.spec.mtu {
		s.stats.oversize++
		s.mu.Unlock()
		return
	}
	depart := now
	if s.spec.mbps > 0 {
		if s.free.After(now) {
			depart = s.free
		}
		if depart.Sub(now) > s.spec.queue {
			s.stats.tail++
			s.mu.Unlock()
			return
		}
		// 28 bytes of IPv4 and UDP header count on the line, as the field lab's shaper counts them.
		s.free = depart.Add(time.Duration(float64(len(b)+28) * 8 / (s.spec.mbps * 1e6) * float64(time.Second)))
		depart = s.free
	}
	s.stats.packets++
	s.stats.bytes += uint64(len(b))
	switch n := len(b); {
	case n < 100:
		s.stats.sizes[0]++
	case n < 400:
		s.stats.sizes[1]++
	case n < 800:
		s.stats.sizes[2]++
	case n < 1200:
		s.stats.sizes[3]++
	case n < 1300:
		s.stats.sizes[4]++
	default:
		s.stats.sizes[5]++
	}
	if s.spec.loss > 0 && s.rng.Float64() < s.spec.loss {
		s.stats.lost++
		s.mu.Unlock()
		return
	}
	s.q = append(s.q, shaped{depart.Add(s.spec.delay), append([]byte(nil), b...)})
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *shaper) run() {
	for {
		s.mu.Lock()
		if len(s.q) == 0 {
			s.mu.Unlock()
			<-s.wake
			continue
		}
		head := s.q[0]
		if d := time.Until(head.due); d > 0 {
			s.mu.Unlock()
			time.Sleep(d)
			continue
		}
		s.q = s.q[1:]
		s.mu.Unlock()
		s.out(head.b)
	}
}

func (s *shaper) snapshot() dirStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// emuLink is the link between one client and the relay.
type emuLink struct {
	addr     *net.UDPAddr // where the client dials
	up, down *shaper
}

func startLink(t testing.TB, relay string, spec linkSpec) *emuLink {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp4", relay)
	if err != nil {
		t.Fatal(err)
	}
	_ = front.SetReadBuffer(4 << 20)
	_ = back.(*net.UDPConn).SetReadBuffer(4 << 20)
	t.Cleanup(func() { front.Close(); back.Close() })
	var client atomic.Pointer[net.UDPAddr]
	l := &emuLink{addr: front.LocalAddr().(*net.UDPAddr)}
	seed := max(spec.seed, 1)
	l.up = newShaper(spec, seed, func(b []byte) { _, _ = back.Write(b) })
	l.down = newShaper(spec, seed+1, func(b []byte) {
		if c := client.Load(); c != nil {
			_, _ = front.WriteToUDP(b, c)
		}
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(from)
			l.up.send(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			l.down.send(buf[:n])
		}
	}()
	return l
}

// labSession starts a relay, a link and the product client's session across it (carrier Q only).
func labSession(t testing.TB, spec linkSpec, opts Options) (*romeclient.Session, *emuLink, *Relay) {
	t.Helper()
	r := Start(t, opts)
	l := r.NewUser(t, "")
	link := startLink(t, net.JoinHostPort("127.0.0.1", fmt.Sprint(l.Port)), spec)
	l.Port = uint16(link.addr.Port)
	s := romeclient.New(romeclient.Config{Link: l, Order: []romeclient.CarrierKind{romeclient.CarrierQ}})
	t.Cleanup(func() { _ = s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("session across %v: %v", spec, err)
	}
	return s, link, r
}

// labLong reports whether the long cells run (ROME_UDP_LAB=1): the short ones always do.
func labLong() bool { return os.Getenv("ROME_UDP_LAB") != "" }

// ---- a real-time flow ---------------------------------------------------------------------------------------

// rtResult is one real-time run: the app's view.
type rtResult struct {
	sent, echoed       int
	min, p50, p95, p99 time.Duration
	wire               uint64 // bytes the link carried, both directions (UDP payloads of the outer connection)
	app                uint64 // bytes the app sent and received
	missing            [4]int // packets without an echo, per quarter of the run
}

func (r rtResult) loss() float64 { return 1 - float64(r.echoed)/float64(max(r.sent, 1)) }
func (r rtResult) String() string {
	return fmt.Sprintf("sent %d, no echo within 1 s %.2f %%, round trip min %v p50 %v p95 %v p99 %v (jitter p95-min %v), wire/app bytes %.3f, missing per quarter %v",
		r.sent, r.loss()*100, r.min.Round(time.Millisecond), r.p50.Round(time.Millisecond), r.p95.Round(time.Millisecond),
		r.p99.Round(time.Millisecond), (r.p95 - r.min).Round(time.Millisecond), float64(r.wire)/float64(max(r.app, 1)), r.missing)
}

// originEcho echoes each datagram unchanged, as the field lab's origin does.
func originEcho(t testing.TB) string {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadBuffer(4 << 20)
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(buf[:n], addr)
		}
	}()
	return c.LocalAddr().String()
}

// runRealtime sends pps packets of size bytes a second for d through u to the echo and matches the echoes.
func runRealtime(t testing.TB, u tunnel.UDPSession, link *emuLink, echo string, pps, size int, d time.Duration) rtResult {
	t.Helper()
	n := int(d.Seconds() * float64(pps))
	sentAt := make([]time.Time, n)
	rtt := make([]time.Duration, n)
	var mu sync.Mutex
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			b, _, err := u.Receive(ctx)
			if err != nil {
				return
			}
			if len(b) < 4 {
				continue
			}
			i := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
			now := time.Now()
			mu.Lock()
			if i < n && rtt[i] == 0 && !sentAt[i].IsZero() {
				rtt[i] = now.Sub(sentAt[i])
			}
			mu.Unlock()
		}
	}()
	// One warm packet opens the flow before the clock starts.
	warm := make([]byte, size)
	warm[0] = 0xff
	_ = u.Send(warm, echo)
	time.Sleep(500 * time.Millisecond)
	up0, down0 := link.up.snapshot(), link.down.snapshot()
	start := time.Now()
	p := make([]byte, size)
	for i := range n {
		if d := time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(pps))); d > 0 {
			time.Sleep(d)
		}
		p[0], p[1], p[2], p[3] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		mu.Lock()
		sentAt[i] = time.Now()
		mu.Unlock()
		_ = u.Send(p, echo)
	}
	time.Sleep(time.Second + 100*time.Millisecond)
	cancel()
	<-done
	up1, down1 := link.up.snapshot(), link.down.snapshot()
	res := rtResult{sent: n, wire: up1.bytes - up0.bytes + down1.bytes - down0.bytes}
	var got []time.Duration
	mu.Lock()
	for _, r := range rtt {
		if r > 0 && r <= time.Second {
			got = append(got, r)
		}
	}
	mu.Unlock()
	res.echoed = len(got)
	for i, r := range rtt {
		if r == 0 || r > time.Second {
			res.missing[min(i*4/max(n, 1), 3)]++
		}
	}
	res.app = uint64(n*size + len(got)*size)
	if len(got) > 0 {
		slices.Sort(got)
		res.min, res.p50 = got[0], got[len(got)/2]
		res.p95, res.p99 = got[len(got)*95/100], got[len(got)*99/100]
	}
	return res
}

// ---- an inner QUIC download ---------------------------------------------------------------------------------

// innerALPN is the inner connection's protocol.
const innerALPN = "rome-udp-lab"

// originQUIC serves an endless stream to each connection, with quic-go's default sender (NewReno) and 1200-byte
// first packets, as the field lab's HTTP/3 origin; maxPacket caps the origin's packets (0: quic-go's path MTU
// discovery, up to 1452 on loopback).
func originQUIC(t testing.TB, maxPacket int) string {
	t.Helper()
	cert, _, _ := certificate(t)
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadBuffer(4 << 20)
	_ = c.SetWriteBuffer(4 << 20)
	conf := &quic.Config{InitialPacketSize: 1200, MaxIdleTimeout: 10 * time.Second}
	if maxPacket > 0 {
		conf.InitialPacketSize = uint16(min(maxPacket, 1200))
		conf.DisablePathMTUDiscovery = maxPacket <= 1200
	}
	tr := &quic.Transport{Conn: c}
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{innerALPN}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); tr.Close(); c.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			t.Cleanup(func() {
				st := conn.ConnectionStats()
				t.Logf("origin conn: sent %d pkts %d B, lost %d pkts, rtt min %v srtt %v", st.PacketsSent, st.BytesSent, st.PacketsLost, st.MinRTT, st.SmoothedRTT)
			})
			go func() {
				str, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				filler := make([]byte, 64<<10)
				for {
					if _, err := str.Write(filler); err != nil {
						return
					}
				}
			}()
		}
	}()
	return c.LocalAddr().String()
}

// tunnelConn is a net.PacketConn over one tunnel.UDPSession, as an app's UDP socket behind the tunnel device:
// sendMax is the largest payload the device's MTU lets the app send (1252 with the product's 1280-byte MTU over
// IPv4); larger ones are dropped, as the device drops them.
type tunnelConn struct {
	u       tunnel.UDPSession
	sendMax int
	ctx     context.Context
	cancel  context.CancelFunc
	// sizes of what the app received
	rx, rxBig atomic.Uint64
}

func newTunnelConn(u tunnel.UDPSession, sendMax int) *tunnelConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &tunnelConn{u: u, sendMax: sendMax, ctx: ctx, cancel: cancel}
}

func (c *tunnelConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b, from, err := c.u.Receive(c.ctx)
	if err != nil {
		return 0, nil, net.ErrClosed
	}
	c.rx.Add(1)
	if len(b) > 1252 {
		c.rxBig.Add(1)
	}
	addr, err := net.ResolveUDPAddr("udp", from)
	if err != nil {
		return 0, nil, err
	}
	return copy(p, b), addr, nil
}

func (c *tunnelConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.sendMax > 0 && len(p) > c.sendMax {
		return len(p), nil
	}
	return len(p), c.u.Send(p, addr.String())
}
func (c *tunnelConn) Close() error { c.cancel(); return c.u.Close() }
func (c *tunnelConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 40000}
}
func (c *tunnelConn) SetDeadline(time.Time) error { return nil }

// SetReadDeadline is how quic-go's Transport unblocks its reader when it closes: any deadline ends the reads.
func (c *tunnelConn) SetReadDeadline(d time.Time) error {
	if !d.IsZero() {
		c.cancel()
	}
	return nil
}
func (c *tunnelConn) SetWriteDeadline(time.Time) error { return nil }

// dlResult is one inner download.
type dlResult struct {
	mbps       float64
	innerLost  uint64  // packets the origin's sender declared lost (not visible here: the client's view is rxBig)
	rx, rxBig  uint64  // inner datagrams the app received, and those over 1252 bytes
	wirePerApp float64 // downlink bytes on the link per byte of goodput
}

func (r dlResult) String() string {
	return fmt.Sprintf("%.2f Mbit/s (inner datagrams %d, %d over 1252 B; link bytes per goodput byte %.3f)", r.mbps, r.rx, r.rxBig, r.wirePerApp)
}

// runDownload downloads from origin through u for warm+measure and returns the goodput over measure.
func runDownload(t testing.TB, u tunnel.UDPSession, link *emuLink, origin string, sendMax int, warm, measure time.Duration) dlResult {
	t.Helper()
	pc := newTunnelConn(u, sendMax)
	tr := &quic.Transport{Conn: pc}
	defer tr.Close()
	addr, _ := net.ResolveUDPAddr("udp", origin)
	ctx, cancel := context.WithTimeout(context.Background(), warm+measure+20*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{innerALPN}},
		&quic.Config{InitialPacketSize: 1200, MaxIdleTimeout: 10 * time.Second,
			MaxStreamReceiveWindow: 16 << 20, MaxConnectionReceiveWindow: 32 << 20})
	if err != nil {
		t.Fatalf("inner QUIC dial: %v", err)
	}
	defer conn.CloseWithError(0, "")
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var total atomic.Uint64
	failed := make(chan error, 1)
	go func() {
		buf := make([]byte, 256<<10)
		for {
			n, err := str.Read(buf)
			total.Add(uint64(n))
			if err != nil {
				if !errors.Is(err, io.EOF) {
					select {
					case failed <- err:
					default:
					}
				}
				return
			}
		}
	}()
	time.Sleep(warm)
	b0, d0 := total.Load(), link.down.snapshot()
	select {
	case err := <-failed:
		t.Logf("inner download ended early: %v", err)
	case <-time.After(measure):
	}
	b1, d1 := total.Load(), link.down.snapshot()
	res := dlResult{mbps: float64(b1-b0) * 8 / measure.Seconds() / 1e6, rx: pc.rx.Load(), rxBig: pc.rxBig.Load()}
	if b1 > b0 {
		res.wirePerApp = float64(d1.bytes-d0.bytes) / float64(b1-b0)
	}
	return res
}
