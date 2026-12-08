//go:build sim

// Package solomongoodput is solomon-goodput's in-process emulation: Solomon-shaped and Hysteria-2-shaped QUIC
// transfers over one Cuven Sim path (internal/sim: virtual time, a 20 Mbit/s bottleneck with a drop-tail queue of
// one BDP, 40 ms each way, IPv4+UDP headers counted on the wire, a 1500-byte MTU). It follows rome-goodput's
// internal/romegoodput and measures the two clean cells of solomon-goodput's task: in-tunnel HTTP/3 (an inner QUIC
// download through a TUN of MTU 1280, the app's) and bulk download (TCP-TERM's stream).
//
// The rows are shapes, not the products: the same quic-go fork on every row, so only packetization, padding and the
// relay's sender differ:
//
//   - Solomon: the relay's carrier (Initial 1200 B; FullPad over the profile's down wire policy, or the lean
//     policy), the relay-wide sender of a 标准 session granted trm (losstol, police-wrapped), and per tunnel packet
//     the HTTP Datagram prefix (quarter stream ID, context ID: 2 B), the version 4 envelope (21 B, padded downstream
//     to the default buckets unless lean), WireGuard's 32 B and the inner IPv4+UDP header (28 B), the inner packet
//     padded to 16 B as WireGuard does, at most the TUN's 1280.
//   - HY2: quic-go's defaults as Hysteria 2 uses them (Initial 1252 B, upstream PMTUD), BBRv1, UDP payloads behind
//     Hysteria's 24-byte UDP header, fragmented when they do not fit.
//
// Run: go test -tags sim -run TestSolomonGoodput -v ./internal/solomongoodput (SOLOMON_GOODPUT_N=n, default 3;
// SOLOMON_GOODPUT_CELLS=h3,down).
package solomongoodput

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
	"github.com/yujielab/cuven-vpn/core/internal/sim"
	"github.com/yujielab/cuven-vpn/core/shaping/profile"
)

const (
	rateBps  = 20_000_000
	oneWay   = 40 * time.Millisecond
	ipv4UDP  = 28
	mtu1500  = 1500 - ipv4UDP
	tunMTU   = 1280 // the app's TUN (ios VPNProfile.mtu, fieldlab.SolomonMTU)
	chunk    = 32 << 10
	bin      = 100 * time.Millisecond
	warm     = 5 * time.Second
	measure  = 20 * time.Second
	duration = warm + measure

	solomonPrefix = 2 + 21 + 32 // HTTP Datagram prefix, envelope v4, WireGuard
	hy2Prefix     = 24
)

type sizePolicy interface {
	PacketSize(size, max int, ackOnly bool) int
}

// row is one transport shape.
type row struct {
	name           string
	client, server quic.Config
	policy         func() sizePolicy // the relay's packet size policy (nil: none)
	solomon        bool              // Solomon's tunnel framing; false: Hysteria 2's
	bucketDown     bool              // the relay pads Data envelopes to the default buckets
	cc             string            // the relay's sender: "losstol", "bbr1" (Config), "" (NewReno)
}

func solomonConfigs() (client, server quic.Config) {
	client = quic.Config{InitialPacketSize: 1200, EnableDatagrams: true, MaxIdleTimeout: time.Hour,
		MaxStreamReceiveWindow: 16 << 20, MaxConnectionReceiveWindow: 16 << 20}
	server = quic.Config{InitialPacketSize: 1200, EnableDatagrams: true, MaxIdleTimeout: time.Hour,
		MaxStreamReceiveWindow: 16 << 20, MaxConnectionReceiveWindow: 16 << 20}
	return
}

// solomonShipped is 标准 as shipped: FullPad over the profile's down wire policy, bucketed envelopes, losstol.
func solomonShipped() row {
	c, s := solomonConfigs()
	return row{name: "Solomon 标准 (shipped)", client: c, server: s, solomon: true, bucketDown: true, cc: "losstol",
		policy: func() sizePolicy {
			return cuventransport.NewFullPadPolicy(profile.NewWirePolicy(profile.Active(), false, 0), nil)
		}}
}

// solomonNoFullPad is the relay's -fullpad=false: the wire policy alone, bucketed envelopes.
func solomonNoFullPad() row {
	r := solomonShipped()
	r.name = "Solomon -fullpad=false"
	r.policy = func() sizePolicy { return profile.NewWirePolicy(profile.Active(), false, 0) }
	return r
}

// solomonLean is the lean wire: bulk-sized packets keep their size, bulk Data envelopes are not bucket-padded.
func solomonLean() row {
	r := solomonShipped()
	r.name = "Solomon lean"
	r.bucketDown = false
	r.policy = func() sizePolicy {
		return cuventransport.NewLeanBulkPolicy(profile.NewWirePolicy(profile.Active(), false, 0))
	}
	return r
}

func hy2Row() row {
	c := quic.Config{InitialPacketSize: 1252, EnableDatagrams: true, CongestionControlBBR: true,
		InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20, MaxIdleTimeout: time.Hour}
	return row{name: "HY2-shape (bbr)", client: c, server: c}
}

type result struct {
	full     float64 // payload Mbit/s over 5-25 s
	queueMs  float64 // the sender's smoothed RTT less its minimum at the end
	payload  uint64
	wireData uint64
	lost     uint64
}

type meter struct {
	mu    sync.Mutex
	start time.Time
	bins  []int64
}

func (m *meter) add(n int) {
	m.mu.Lock()
	i := int(time.Since(m.start) / bin)
	for len(m.bins) <= i {
		m.bins = append(m.bins, 0)
	}
	m.bins[i] += int64(n)
	m.mu.Unlock()
}

func (m *meter) bytes(from, to time.Duration) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var sum int64
	for i := int(from / bin); i < int(to/bin) && i < len(m.bins); i++ {
		sum += m.bins[i]
	}
	return sum
}

func (m *meter) goodput(from, to time.Duration) float64 {
	return float64(m.bytes(from, to)) * 8 / (to - from).Seconds() / 1e6
}

type dfEndpoint struct{ *sim.Endpoint }

func (dfEndpoint) CuvenDropsOversize() bool { return true }

func path(seed uint64) *sim.Path {
	imp := sim.Impairment{RateBps: rateBps, Delay: oneWay, Overhead: ipv4UDP, MaxPayload: mtu1500, Jitter: time.Millisecond}
	return sim.NewPath(imp, imp, seed)
}

func install(t *testing.T, c *quic.Conn, ctrl congestion.Controller) {
	for {
		err := c.SetInitialCongestionControl(ctrl)
		if !errors.Is(err, quic.ErrHandshakeNotConfirmed) {
			if err != nil {
				t.Fatalf("install: %v", err)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func connect(t *testing.T, r row, p *sim.Path) (client, server *quic.Conn) {
	serverTLS, clientTLS, err := sim.SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	sc := r.server.Clone()
	if r.policy != nil {
		sc.PacketSizePolicy = r.policy()
	}
	sc.CongestionControlBBR = sc.CongestionControlBBR || r.cc == "bbr1"
	ln, err := quic.Listen(dfEndpoint{p.Endpoint(1)}, serverTLS, sc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan *quic.Conn, 1)
	go func() {
		c, _ := ln.Accept(context.Background())
		accepted <- c
	}()
	client, err = quic.Dial(context.Background(), dfEndpoint{p.Endpoint(0)}, p.Endpoint(0).RemoteAddr(), clientTLS, r.client.Clone())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	if server == nil {
		t.Fatal("not accepted")
	}
	if r.cc == "losstol" {
		install(t, server, police.Wrap(losstol.NewQUIC()))
	}
	return client, server
}

func pump(w io.Writer) {
	buf := make([]byte, chunk)
	deadline := time.Now().Add(duration + time.Second)
	for time.Now().Before(deadline) {
		if _, err := w.Write(buf); err != nil {
			return
		}
	}
}

func drain(r io.Reader, m *meter) {
	buf := make([]byte, 64<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			m.add(n)
		}
		if err != nil {
			return
		}
	}
}

// bulkDown is TCP-TERM's download: one relay stream, sent as fast as the sender allows.
func bulkDown(t *testing.T, r row, seed uint64) (res result) {
	synctest.Test(t, func(t *testing.T) {
		p := path(seed)
		client, server := connect(t, r, p)
		m := &meter{}
		accepted := make(chan *quic.Stream, 1)
		go func() {
			s, _ := client.AcceptStream(context.Background())
			accepted <- s
		}()
		_, before := p.Stats()
		st, err := server.OpenStreamSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		m.start = time.Now()
		go pump(st)
		go func() {
			if s := <-accepted; s != nil {
				drain(s, m)
			}
		}()
		time.Sleep(duration)
		stats := server.ConnectionStats()
		_, after := p.Stats()
		res = result{full: m.goodput(warm, duration), queueMs: float64(stats.SmoothedRTT-stats.MinRTT) / 1e6,
			payload: uint64(m.bytes(0, duration)), wireData: after.BytesDelivered - before.BytesDelivered,
			lost: stats.PacketsLost}
		client.CloseWithError(0, "")
		server.CloseWithError(0, "")
		p.Endpoint(0).Close()
		p.Endpoint(1).Close()
		synctest.Wait()
	})
	return res
}

// tunnelConn is one end of the inner path: inner UDP payloads in the outer connection's DATAGRAM frames, framed as
// the row's product frames them.
type tunnelConn struct {
	conn     *quic.Conn
	r        row
	relay    bool
	in       chan []byte
	ctx      context.Context
	cancel   context.CancelFunc
	wmu      sync.Mutex
	pktID    uint16
	frags    map[uint16][][]byte
	rng      *rand.Rand
	overflow atomic.Int64
}

type tunAddr struct{}

func (tunAddr) Network() string { return "tun" }
func (tunAddr) String() string  { return "tun" }

func newTunnelConn(c *quic.Conn, r row, relay bool, seed uint64) *tunnelConn {
	ctx, cancel := context.WithCancel(context.Background())
	d := &tunnelConn{conn: c, r: r, relay: relay, in: make(chan []byte, 4096), ctx: ctx, cancel: cancel,
		frags: map[uint16][][]byte{}, rng: rand.New(rand.NewPCG(seed, 7))}
	go d.readDatagrams()
	return d
}

func (d *tunnelConn) deliver(p []byte) {
	select {
	case d.in <- p:
	default:
	}
}

func (d *tunnelConn) readDatagrams() {
	for {
		data, err := d.conn.ReceiveDatagram(d.ctx)
		if err != nil {
			return
		}
		if len(data) < hy2Prefix { // the warm-up's datagrams
			continue
		}
		if d.r.solomon {
			n := int(data[0])<<8 | int(data[1]) // the emulation's own length field, inside the envelope's bytes
			d.deliver(data[solomonPrefix : solomonPrefix+n])
			continue
		}
		id, frag, count := uint16(data[0])<<8|uint16(data[1]), int(data[2]), int(data[3])
		if count <= 1 {
			d.deliver(data[hy2Prefix:])
			continue
		}
		parts := d.frags[id]
		if parts == nil {
			parts = make([][]byte, count)
			d.frags[id] = parts
			delete(d.frags, id-64)
		}
		parts[frag] = data[hy2Prefix:]
		var whole []byte
		for _, part := range parts {
			if part == nil {
				whole = nil
				break
			}
			whole = append(whole, part...)
		}
		if whole != nil {
			delete(d.frags, id)
			d.deliver(whole)
		}
	}
}

func (d *tunnelConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-d.in:
		return copy(b, p), tunAddr{}, nil
	case <-d.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (d *tunnelConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if d.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	room := d.conn.MaxDatagramPayload()
	if d.r.solomon {
		if len(b)+ipv4UDP > tunMTU {
			return len(b), nil // the TUN drops it (the inner PMTUD's probes)
		}
		inner := min((len(b)+ipv4UDP+15)/16*16, tunMTU) // WireGuard's padding to 16
		envelope := 21 + 32 + inner
		if d.relay && d.r.bucketDown {
			envelope = cuventransport.BucketSize(d.rng.Uint64(), envelope, min(room-2, cuventransport.MaxDatagramSize))
		}
		size := 2 + envelope
		if size > room {
			d.overflow.Add(1)
			return len(b), nil
		}
		msg := make([]byte, size)
		msg[0], msg[1] = byte(len(b)>>8), byte(len(b))
		copy(msg[solomonPrefix:], b)
		_ = d.conn.SendDatagram(msg)
		return len(b), nil
	}
	room -= hy2Prefix
	count := max(1, (len(b)+room-1)/room)
	for i := range count {
		part := b[i*len(b)/count : (i+1)*len(b)/count]
		msg := make([]byte, hy2Prefix+len(part))
		msg[0], msg[1], msg[2], msg[3] = byte(d.pktID>>8), byte(d.pktID), byte(i), byte(count)
		copy(msg[hy2Prefix:], part)
		_ = d.conn.SendDatagram(msg)
	}
	d.pktID++
	return len(b), nil
}

func (d *tunnelConn) CuvenDropsOversize() bool         { return true }
func (d *tunnelConn) Close() error                     { d.cancel(); return nil }
func (d *tunnelConn) LocalAddr() net.Addr              { return tunAddr{} }
func (d *tunnelConn) SetDeadline(time.Time) error      { return nil }
func (d *tunnelConn) SetReadDeadline(time.Time) error  { return nil }
func (d *tunnelConn) SetWriteDeadline(time.Time) error { return nil }

// h3Down is the lab's h3-down: an inner QUIC download (both ends at a 1200 B Initial, as speed.labQUIC) from the
// origin behind the relay. For a Solomon row the inner path is the TUN (1252 B UDP payloads at most); for HY2 the
// SOCKS5 association, which fragments what does not fit.
func h3Down(t *testing.T, r row, seed uint64) (res result) {
	synctest.Test(t, func(t *testing.T) {
		p := path(seed)
		client, server := connect(t, r, p)
		// The lab's tunnel is up and warm before the cell starts: wait for the outer PMTUD (Solomon carries what does
		// not fit yet in a capsule or Split, which the emulation leaves out).
		for i := 0; i < 300 && min(client.MaxDatagramPayload(), server.MaxDatagramPayload()) < 1400; i++ {
			_ = client.SendDatagram([]byte{0, 0})
			time.Sleep(100 * time.Millisecond)
		}
		inC, inS := newTunnelConn(client, r, false, seed), newTunnelConn(server, r, true, seed+1)
		serverTLS, clientTLS, err := sim.SelfSigned()
		if err != nil {
			t.Fatal(err)
		}
		ic := &quic.Config{MaxIdleTimeout: time.Hour, InitialPacketSize: 1200}
		ln, err := quic.Listen(inS, serverTLS, ic)
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan *quic.Conn, 1)
		go func() {
			c, _ := ln.Accept(context.Background())
			accepted <- c
		}()
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		inner, err := quic.Dial(dctx, inC, tunAddr{}, clientTLS, ic.Clone())
		dcancel()
		if err != nil {
			t.Fatalf("inner dial: %v; outer: %v / %v; overflow %d", err, context.Cause(client.Context()), context.Cause(server.Context()), inC.overflow.Load())
		}
		origin := <-accepted
		m := &meter{}
		_, before := p.Stats()
		got := make(chan *quic.Stream, 1)
		go func() {
			s, _ := inner.AcceptStream(context.Background())
			got <- s
		}()
		st, err := origin.OpenStreamSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		m.start = time.Now()
		go pump(st)
		go func() {
			if s := <-got; s != nil {
				drain(s, m)
			}
		}()
		time.Sleep(duration)
		stats := server.ConnectionStats()
		_, after := p.Stats()
		res = result{full: m.goodput(warm, duration), queueMs: float64(stats.SmoothedRTT-stats.MinRTT) / 1e6,
			payload: uint64(m.bytes(0, duration)), wireData: after.BytesDelivered - before.BytesDelivered,
			lost: stats.PacketsLost}
		inner.CloseWithError(0, "")
		origin.CloseWithError(0, "")
		inC.Close()
		inS.Close()
		ln.Close()
		client.CloseWithError(0, "")
		server.CloseWithError(0, "")
		p.Endpoint(0).Close()
		p.Endpoint(1).Close()
		synctest.Wait()
	})
	return res
}

func meanSD(xs []float64) (float64, float64) {
	var s float64
	for _, x := range xs {
		s += x
	}
	m := s / float64(len(xs))
	var v float64
	for _, x := range xs {
		v += (x - m) * (x - m)
	}
	if len(xs) > 1 {
		v /= float64(len(xs) - 1)
	}
	return m, math.Sqrt(v)
}

// Ceilings: payload Mbit/s at 20 Mbit/s when every packet is full. A TCP-TERM stream packet of 1452 B carries 1429 B
// (1 + 4 DCID + 2 PN + 16 tag + 6 STREAM header). An inner QUIC packet of 1252 B through the TUN carries 1223 B, and
// the outer packet is the Solomon datagram (2 + 21 + 32 + 1280) plus 1 + 4 + 2 + 16 + 3 (DATAGRAM frame) bytes.
func streamCeiling(size int) float64 { return rateBps / 1e6 * float64(size-29) / float64(size+ipv4UDP) }

func h3Ceiling(outer int) float64 { return rateBps / 1e6 * 1223 / float64(outer+ipv4UDP) }

// TestSolomonGoodput prints, per cell and row, the mean ± SD over n seeds.
func TestSolomonGoodput(t *testing.T) {
	n := 3
	if v, err := strconv.Atoi(os.Getenv("SOLOMON_GOODPUT_N")); err == nil && v > 0 {
		n = v
	}
	cells := []struct {
		name string
		run  func(*testing.T, row, uint64) result
		rows []row
	}{
		{"h3", h3Down, []row{hy2Row(), solomonShipped(), solomonNoFullPad(), solomonLean()}},
		{"down", bulkDown, []row{hy2Row(), solomonShipped(), solomonLean()}},
	}
	lean := solomonPrefix + tunMTU + 26
	t.Logf("20 Mbit/s, 80 ms RTT, 1 BDP queue, n=%d; ceilings: stream 1452 B %.2f; h3 in a 1280 TUN shipped (1452 B) %.2f, lean (%d B) %.2f",
		n, streamCeiling(1452), h3Ceiling(1452), lean, h3Ceiling(lean))
	t.Logf("%-5s %-24s %12s %10s %8s %8s", "cell", "row", "5-25s Mbit/s", "queue ms", "pl/wire", "lost")
	only := os.Getenv("SOLOMON_GOODPUT_CELLS")
	for _, c := range cells {
		if only != "" && !strings.Contains(","+only+",", ","+c.name+",") {
			continue
		}
		for _, r := range c.rows {
			var g, q, eff, lost []float64
			for i := range n {
				res := c.run(t, r, uint64(1000+i))
				g, q = append(g, res.full), append(q, res.queueMs)
				eff = append(eff, float64(res.payload)/float64(max(res.wireData, 1)))
				lost = append(lost, float64(res.lost))
			}
			f := func(xs []float64, prec int) string {
				m, sd := meanSD(xs)
				return fmt.Sprintf("%.*f±%.*f", prec, m, prec, sd)
			}
			t.Logf("%-5s %-24s %12s %10s %8s %8s", c.name, r.name, f(g, 2), f(q, 1), f(eff, 3), f(lost, 0))
		}
	}
}
