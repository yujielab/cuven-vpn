//go:build sim

// Package romegoodput is rome-goodput's in-process emulation: Rome-shaped and Hysteria-2-shaped QUIC transfers over
// one Cuven Sim path (internal/sim: virtual time, a 20 Mbit/s bottleneck with a drop-tail queue of one BDP, 40 ms
// each way, IPv4+UDP headers counted on the wire, a 1500-byte MTU). It measures goodput per byte on the wire and
// time to line rate, for the cells where both sides fill the link: upload, download and H3 in the tunnel.
//
// The rows are shapes, not the products: the same quic-go fork and BBRv1 on every row (HY2-bbr is a port of the
// same Chromium BBRv1), so only packetization, PMTUD, ACK policy and framing differ:
//
//   - Rome: carrier Q's settings (Initial 1200 B, the relay's FullPad policy on its packets), each flow write an
//     HTTP/3 DATA frame (32 KiB), UDP payloads in HTTP Datagrams behind a 2-byte prefix (quarter stream ID, flow ID).
//   - HY2: quic-go's defaults as Hysteria 2 uses them (Initial 1252 B, upstream PMTUD), raw streams, UDP payloads
//     behind Hysteria's 24-byte UDP header (session, packet and fragment IDs, a 15-byte address).
//
// Run: go test -tags sim -run TestGoodput -v ./internal/romegoodput (ROME_GOODPUT_N=n, default 3).
package romegoodput

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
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
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/internal/pmtufit"
	"github.com/yujielab/cuven-vpn/core/internal/sim"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/shaping/profile"
)

const (
	rateBps   = 20_000_000
	oneWay    = 40 * time.Millisecond
	ipv4UDP   = 28
	mtu1500   = 1500 - ipv4UDP
	chunk     = 32 << 10
	bin       = 100 * time.Millisecond
	warm      = 5 * time.Second  // the lab's warm-up (speed.warmFor on this path), not measured
	measure   = 20 * time.Second // the lab's window (cuven-matrix -window; -quick uses 10 s)
	duration  = warm + measure
	lineShare = 0.95 // "at line rate": a 500 ms window at 95 % of the payload ceiling
)

// row is one transport shape.
type row struct {
	name             string
	client, server   quic.Config
	h3Data           bool                         // each write is an HTTP/3 DATA frame
	fullPad          bool                         // the relay's FullPad policy on the server's packets
	bulkKeep         bool                         // nofullpad: packets of 1100 B and more keep their size, smaller ones get the wire policy
	wire             bool                         // the relay's profile wire policy (on by default), under FullPad when both
	datagramPrefix   int                          // bytes before a UDP payload in a DATAGRAM frame
	receivePacketMax int                          // quic.SetMaxReceivePacketSize (0: 1452)
	cc               string                       // romecc sender on both ends (the relay's -rome-quic-cc, the client's up-cc); "": BBRv1
	exp              string                       // core/rome/exp switches in force while the row runs (read by romecc.New)
	ctrl             func() congestion.Controller // a controller on both ends instead of cc (Hysteria's Brutal)
	loss             float64                      // the path's random loss each way, before the queue (the lab's emulate order)
	fit              bool                         // exp:fit on both tunnel ends (internal/pmtufit)
	capband          bool                         // exp:capband: payloads FullPad would pad by more than 64 B go in capsules
}

func romeRow(name string, pmtu1500, ackdec, nofullpad bool) row {
	r := row{name: name, h3Data: true, fullPad: !nofullpad, bulkKeep: nofullpad, wire: true, datagramPrefix: 2,
		client: quic.Config{InitialPacketSize: 1200, EnableDatagrams: true, CongestionControlBBR: true,
			MaxStreamReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 16 << 20, MaxIdleTimeout: time.Hour},
		server: quic.Config{InitialPacketSize: 1200, EnableDatagrams: true, CongestionControlBBR: true,
			MaxStreamReceiveWindow: 16 << 20, MaxConnectionReceiveWindow: 16 << 20, MaxIdleTimeout: time.Hour}}
	if pmtu1500 {
		r.receivePacketMax = 1472
		for _, c := range []*quic.Config{&r.client, &r.server} {
			c.MaxPacketSize, c.FastPMTUD = 1472, true
		}
	}
	if ackdec {
		r.client.AckDecimation, r.server.AckDecimation = true, true
	}
	return r
}

// romeAllOn is the final row's combination as far as the emulation reaches it: pmtu1500, ackdec and nofullpad;
// udpfec's envelope on every UDP payload (quarter stream ID 1, FEC flow ID 0 as a 1-byte varint, kind 1, sequence
// number 4, TLV length 1, then the flow ID 1: 9 bytes instead of 2; no repairs on a clean path. It was modelled as 15
// while rome.FECFlowID was 2^32); and the cc
// session's losstol sender with its switches, uplink and downlink. connect, recovery and page switches change nothing
// on a clean bulk path.
func romeAllOn() row {
	r := romeRow("Rome all-on (udpfec, losstol)", true, true, true)
	r.datagramPrefix = udpfecPrefix
	r.cc = "losstol"
	r.exp = "pmtu1500,ackdec,nofullpad,udpfec,cc-rttconfirm,cc-lt-probe=64,cc-lt-police,low-queue,losstol"
	return r
}

// udpfecPrefix is the bytes ahead of a UDP payload in an HTTP Datagram under udpfec (romeAllOn).
const udpfecPrefix = 9

func hy2Row() row {
	c := quic.Config{InitialPacketSize: 1252, EnableDatagrams: true, CongestionControlBBR: true,
		InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
		InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20, MaxIdleTimeout: time.Hour}
	return row{name: "HY2-shape", client: c, server: c, datagramPrefix: 24}
}

// result is one run of one cell.
type result struct {
	early       float64 // payload Mbit/s over the first 10 s after the request
	quick, full float64 // payload Mbit/s over the lab's windows: 10 s (-quick) and 20 s after the 5 s warm-up
	payload     uint64  // payload bytes over the whole run
	toLine      time.Duration
	queueMs     float64 // sender's smoothed RTT less the minimum at the end
	dataPkts    uint64  // packets on the data direction
	revPkts     uint64  // packets on the reverse direction (ACK-only, mostly)
	wireData    uint64  // wire bytes on the data direction
	lost        uint64  // sender's lost packets
	maxSize     int     // the data sender's packet size at the end
	sentBytes   uint64  // the data sender's UDP payload bytes sent (ConnectionStats.BytesSent), from the start
}

// meter counts payload bytes as they arrive.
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

func (m *meter) goodput(from, to time.Duration) float64 {
	return float64(m.bytes(from, to)) * 8 / (to - from).Seconds() / 1e6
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

// toLine is the end of the first 500 ms window at lineShare of ceiling (Mbit/s).
func (m *meter) toLine(ceiling float64) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	const w = 5
	for i := w; i <= len(m.bins); i++ {
		var sum int64
		for _, b := range m.bins[i-w : i] {
			sum += b
		}
		if float64(sum)*8/(w*bin.Seconds())/1e6 >= lineShare*ceiling {
			return time.Duration(i) * bin
		}
	}
	return -1
}

// ceiling is the payload rate of full packets of size bytes carrying a stream: the wire carries size+28 per packet,
// and per packet 1 + 4 (DCID) + 2 (PN) + 16 (tag) + 6 (STREAM header) bytes are not payload.
func ceiling(size int) float64 {
	return rateBps / 1e6 * float64(size-29) / float64(size+ipv4UDP)
}

// bulkKeep is the relay's nofullpad policy (cuventransport.romeBulkKeep): 1100 B and up keep their size.
type bulkKeep struct {
	inner interface {
		PacketSize(size, max int, ackOnly bool) int
	}
}

func (b bulkKeep) PacketSize(size, max int, ackOnly bool) int {
	if size >= 1100 {
		return size
	}
	return b.inner.PacketSize(size, max, ackOnly)
}

// dfEndpoint is a sim endpoint that tells quic-go it drops oversize packets (quic-go patch 41), as a UDP socket
// with DF set does, so DPLPMTUD runs.
type dfEndpoint struct {
	*sim.Endpoint
	sizes *sizeCount // the server's datagram sizes (tunnel); nil: not counted
}

// sizeCount counts datagrams by size.
type sizeCount struct {
	mu sync.Mutex
	n  map[int]uint64
}

func (e dfEndpoint) WriteTo(b []byte, addr net.Addr) (int, error) {
	if e.sizes != nil {
		e.sizes.mu.Lock()
		e.sizes.n[len(b)]++
		e.sizes.mu.Unlock()
	}
	return e.Endpoint.WriteTo(b, addr)
}

func (dfEndpoint) CuvenDropsOversize() bool { return true }

func path(seed uint64) *sim.Path { return lossyPath(seed, 0) }

// policedPath makes lossyPath the lab's policed path (speed.MatrixPaths): a 10 Mbit/s token bucket of 30 KB on a
// 50 Mbit/s line. TestGoodputLoss sets it.
var policedPath bool

const policedLine, policedRate = 50_000_000, 10_000_000

// lossyPath is path with random loss each way, applied before the queue as the lab's emulate link does.
func lossyPath(seed uint64, loss float64) *sim.Path {
	imp := sim.Impairment{RateBps: rateBps, Delay: oneWay, Overhead: ipv4UDP, MaxPayload: mtu1500, Jitter: time.Millisecond,
		Loss: loss}
	if policedPath {
		imp.RateBps, imp.PolicerBps, imp.PolicerBurst = policedLine, policedRate, 30_000
	}
	return sim.NewPath(imp, imp, seed)
}

// serverSizes, when set, counts the server's datagram sizes (TestH3Fit's size classes).
var serverSizes *sizeCount

// connect dials r's client to r's server over p.
func connect(t *testing.T, r row, p *sim.Path) (client, server *quic.Conn) {
	client, server, _ = connectLn(t, r, p)
	return client, server
}

// connectLn is connect, also returning the listener (closed at the test's end if not before).
func connectLn(t *testing.T, r row, p *sim.Path) (client, server *quic.Conn, ln *quic.Listener) {
	serverTLS, clientTLS, err := sim.SelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	quic.SetMaxReceivePacketSize(r.receivePacketMax)
	sc := r.server.Clone()
	var wire interface {
		PacketSize(size, max int, ackOnly bool) int
	}
	if r.wire {
		wire = profile.NewWirePolicy(profile.Active(), false, 0)
		sc.PacketSizePolicy = wire
	}
	if r.fullPad {
		sc.PacketSizePolicy = cuventransport.NewFullPadPolicy(wire, nil)
	}
	if r.bulkKeep && wire != nil {
		sc.PacketSizePolicy = bulkKeep{wire}
	}
	ln, err = quic.Listen(dfEndpoint{p.Endpoint(1), serverSizes}, serverTLS, sc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan *quic.Conn, 1)
	go func() {
		c, _ := ln.Accept(context.Background())
		accepted <- c
	}()
	client, err = quic.Dial(context.Background(), dfEndpoint{Endpoint: p.Endpoint(0)}, p.Endpoint(0).RemoteAddr(), clientTLS, r.client.Clone())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	if server == nil {
		t.Fatal("not accepted")
	}
	if r.cc != "" || r.ctrl != nil {
		for _, c := range []*quic.Conn{client, server} {
			var ctrl congestion.Controller
			if r.ctrl != nil {
				ctrl = r.ctrl()
			} else {
				ctrl = romecc.New(r.cc)
			}
			for {
				err := c.SetInitialCongestionControl(ctrl)
				if !errors.Is(err, quic.ErrHandshakeNotConfirmed) {
					if err != nil {
						t.Fatalf("install %s: %v", r.cc, err)
					}
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}
	return client, server, ln
}

// pump writes for duration on w, as HTTP/3 DATA frames when h3.
func pump(w io.Writer, h3 bool) {
	buf := make([]byte, chunk+8)
	payload := buf
	if h3 {
		// type 0x00, length 32768 as a 4-byte varint
		buf[0], buf[1], buf[2], buf[3], buf[4] = 0x00, 0x80, 0x00, byte(chunk>>8), byte(chunk&0xff)
		payload = buf[:5+chunk]
	} else {
		payload = buf[:chunk]
	}
	deadline := time.Now().Add(duration + time.Second)
	for time.Now().Before(deadline) {
		if _, err := w.Write(payload); err != nil {
			return
		}
	}
}

// drain reads r into m, subtracting HTTP/3 framing when h3 (5 bytes per 32 KiB).
func drain(r io.Reader, m *meter, h3 bool) {
	buf := make([]byte, 64<<10)
	var total, framing int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if h3 {
				f := (total + chunk + 4) / (chunk + 5) * 5
				m.add(n - int(f-framing))
				framing = f
			} else {
				m.add(n)
			}
		}
		if err != nil {
			return
		}
	}
}

// bulk runs one bulk transfer, up (client sends) or down.
func bulk(t *testing.T, r row, seed uint64, up bool) (res result) {
	synctest.Test(t, func(t *testing.T) {
		p := lossyPath(seed, r.loss)
		client, server := connect(t, r, p)
		sender, receiver := server, client
		if up {
			sender, receiver = client, server
		}
		m := &meter{}
		accepted := make(chan *quic.Stream, 1)
		go func() {
			s, _ := receiver.AcceptStream(context.Background())
			accepted <- s
		}()
		upBefore, downBefore := p.Stats()
		st, err := sender.OpenStreamSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		m.start = time.Now()
		go pump(st, r.h3Data)
		go func() {
			if s := <-accepted; s != nil {
				drain(s, m, r.h3Data)
			}
		}()
		time.Sleep(duration)
		stats := sender.ConnectionStats()
		upAfter, downAfter := p.Stats()
		data, rev := downAfter, upAfter
		dataB, revB := downBefore, upBefore
		if up {
			data, rev, dataB, revB = upAfter, downAfter, upBefore, downBefore
		}
		res = result{early: m.goodput(0, 10*time.Second), quick: m.goodput(warm, warm+10*time.Second),
			full: m.goodput(warm, duration), payload: uint64(m.bytes(0, duration)),
			queueMs:  float64(stats.SmoothedRTT-stats.MinRTT) / 1e6,
			dataPkts: data.Sent - dataB.Sent, revPkts: rev.Sent - revB.Sent,
			wireData: data.BytesDelivered - dataB.BytesDelivered, lost: stats.PacketsLost,
			maxSize: sender.MaxDatagramPayload(), sentBytes: stats.BytesSent}
		res.toLine = m.toLine(ceiling(1452))
		client.CloseWithError(0, "")
		server.CloseWithError(0, "")
		p.Endpoint(0).Close()
		p.Endpoint(1).Close()
		synctest.Wait()
	})
	return res
}

// tunnelConn is one end of a UDP flow carried in the outer connection's DATAGRAM frames behind prefix bytes. A
// payload that does not fit takes the shape's fallback, as the products do: Rome sends it in a DATAGRAM capsule on
// a reliable stream (4 bytes: type, 2-byte length, flow ID), Hysteria 2 splits it into fragments that each carry the
// header (lost if any fragment is lost).
type tunnelConn struct {
	conn     *quic.Conn
	prefix   int
	capsules *quic.Stream // Rome's fallback; nil: fragment
	in       chan []byte
	ctx      context.Context
	cancel   context.CancelFunc
	wmu      sync.Mutex
	innerMax int // the inner path's largest UDP payload (a TUN's MTU less 28); 0: any
	pktID    uint16
	frags    map[uint16][][]byte
	overflow atomic.Int64
	fit      *pmtufit.Fit // exp:fit: the inner flow's probes over the room are dropped; nil: off
	capband  bool         // exp:capband (cuventransport.romeInPadBand's rule, with the 2-byte prefix the room counts)
	batch    []byte       // capband's batch: flushed at 8 KiB or 3 ms after its first capsule, as the relay does
	bt       *time.Timer
}

// flushBatch writes capband's batch; d.wmu is held.
func (d *tunnelConn) flushBatch() {
	if len(d.batch) > 0 {
		_, _ = d.capsules.Write(d.batch)
		d.batch = d.batch[:0]
	}
}

type tunAddr struct{}

func (tunAddr) Network() string { return "tun" }
func (tunAddr) String() string  { return "tun" }

func newTunnelConn(c *quic.Conn, prefix int, capsules *quic.Stream) *tunnelConn {
	ctx, cancel := context.WithCancel(context.Background())
	d := &tunnelConn{conn: c, prefix: prefix, capsules: capsules, in: make(chan []byte, 4096), ctx: ctx, cancel: cancel,
		frags: map[uint16][][]byte{}}
	go d.readDatagrams()
	if capsules != nil {
		go d.readCapsules()
	}
	return d
}

func (d *tunnelConn) deliver(p []byte) {
	select {
	case d.in <- p:
	default: // the socket buffer is full
	}
}

func (d *tunnelConn) readDatagrams() {
	for {
		data, err := d.conn.ReceiveDatagram(d.ctx)
		if err != nil {
			return
		}
		if d.capsules != nil {
			d.deliver(data[d.prefix:])
			continue
		}
		id, frag, count := uint16(data[0])<<8|uint16(data[1]), int(data[2]), int(data[3])
		if count <= 1 {
			d.deliver(data[d.prefix:])
			continue
		}
		parts := d.frags[id]
		if parts == nil {
			parts = make([][]byte, count)
			d.frags[id] = parts
			delete(d.frags, id-64) // an old, incomplete packet is lost
		}
		parts[frag] = data[d.prefix:]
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

func (d *tunnelConn) readCapsules() {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(d.capsules, hdr[:]); err != nil {
			return
		}
		p := make([]byte, int(hdr[1])<<8|int(hdr[2]))
		if _, err := io.ReadFull(d.capsules, p); err != nil {
			return
		}
		d.deliver(p)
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
	if d.innerMax > 0 && len(b) > d.innerMax {
		return len(b), nil // the TUN drops it (the inner PMTUD's probes)
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	room := d.conn.MaxDatagramPayload() - d.prefix
	if d.fit != nil && d.fit.Drop(b, room) {
		return len(b), nil
	}
	if d.capband && d.capsules != nil {
		pad := room - len(b)
		if pad > 64 && pad <= cuventransport.FullPadReach && len(b)+d.prefix >= 1100 {
			first := len(d.batch) == 0
			d.batch = append(d.batch, 0, byte(len(b)>>8), byte(len(b)), 0)
			d.batch = append(d.batch, b...)
			if len(d.batch) >= 8<<10 {
				d.flushBatch()
			} else if first {
				if d.bt == nil {
					d.bt = time.AfterFunc(3*time.Millisecond, func() {
						d.wmu.Lock()
						defer d.wmu.Unlock()
						d.flushBatch()
					})
				} else {
					d.bt.Reset(3 * time.Millisecond)
				}
			}
			return len(b), nil
		}
	}
	if len(b) <= room {
		msg := make([]byte, d.prefix+len(b))
		if d.capsules == nil { // Hysteria's packet ID, one fragment
			msg[0], msg[1], msg[3] = byte(d.pktID>>8), byte(d.pktID), 1
			d.pktID++
		}
		copy(msg[d.prefix:], b)
		_ = d.conn.SendDatagram(msg)
		return len(b), nil
	}
	d.overflow.Add(1)
	if d.capsules != nil {
		msg := make([]byte, 4+len(b))
		msg[1], msg[2] = byte(len(b)>>8), byte(len(b))
		copy(msg[4:], b)
		_, _ = d.capsules.Write(msg)
		return len(b), nil
	}
	count := (len(b) + room - 1) / room
	for i := range count {
		part := b[i*len(b)/count : (i+1)*len(b)/count]
		msg := make([]byte, d.prefix+len(part))
		msg[0], msg[1], msg[2], msg[3] = byte(d.pktID>>8), byte(d.pktID), byte(i), byte(count)
		copy(msg[d.prefix:], part)
		_ = d.conn.SendDatagram(msg)
	}
	d.pktID++
	return len(b), nil
}

func (d *tunnelConn) CuvenDropsOversize() bool { return true }
func (d *tunnelConn) Close() error {
	d.wmu.Lock()
	if d.bt != nil {
		d.bt.Stop()
	}
	d.wmu.Unlock()
	d.cancel()
	return nil
}
func (d *tunnelConn) LocalAddr() net.Addr              { return tunAddr{} }
func (d *tunnelConn) SetDeadline(time.Time) error      { return nil }
func (d *tunnelConn) SetReadDeadline(time.Time) error  { return nil }
func (d *tunnelConn) SetWriteDeadline(time.Time) error { return nil }

// tunnel runs an inner QUIC download (an origin with quic-go's defaults, as an H3 server behind the relay) over
// the outer connection's datagrams.
func tunnel(t *testing.T, r row, seed uint64, innerMax int) (res result) {
	synctest.Test(t, func(t *testing.T) {
		p := lossyPath(seed, r.loss)
		client, server := connect(t, r, p)
		var capC, capS *quic.Stream
		if r.h3Data { // Rome: the session stream carries DATAGRAM capsules
			var err error
			if capC, err = client.OpenStreamSync(context.Background()); err != nil {
				t.Fatal(err)
			}
			_, _ = capC.Write([]byte{0, 0, 0, 0}) // an empty capsule, so the server sees the stream
			if capS, err = server.AcceptStream(context.Background()); err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadFull(capS, make([]byte, 4))
		}
		inC, inS := newTunnelConn(client, r.datagramPrefix, capC), newTunnelConn(server, r.datagramPrefix, capS)
		inC.innerMax, inS.innerMax = innerMax, innerMax
		if r.fit {
			inC.fit, inS.fit = new(pmtufit.Fit), new(pmtufit.Fit)
		}
		inC.capband, inS.capband = r.capband, r.capband
		serverTLS, clientTLS, err := sim.SelfSigned()
		if err != nil {
			t.Fatal(err)
		}
		ic := &quic.Config{MaxIdleTimeout: time.Hour}
		if innerMax > 0 {
			ic.InitialPacketSize = 1200 // the handshake must cross the TUN
		}
		ln, err := quic.Listen(inS, serverTLS, ic)
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan *quic.Conn, 1)
		go func() {
			c, _ := ln.Accept(context.Background())
			accepted <- c
		}()
		inner, err := quic.Dial(context.Background(), inC, tunAddr{}, clientTLS, ic.Clone())
		if err != nil {
			t.Fatal(err)
		}
		origin := <-accepted
		m := &meter{}
		upBefore, downBefore := p.Stats()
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
		go pump(st, true)
		go func() {
			if s := <-got; s != nil {
				drain(s, m, true)
			}
		}()
		time.Sleep(duration)
		stats := origin.ConnectionStats()
		upAfter, downAfter := p.Stats()
		res = result{early: m.goodput(0, 10*time.Second), quick: m.goodput(warm, warm+10*time.Second),
			full: m.goodput(warm, duration), payload: uint64(m.bytes(0, duration)),
			queueMs:  float64(stats.SmoothedRTT-stats.MinRTT) / 1e6,
			dataPkts: downAfter.Sent - downBefore.Sent, revPkts: upAfter.Sent - upBefore.Sent,
			wireData: downAfter.BytesDelivered - downBefore.BytesDelivered, lost: stats.PacketsLost,
			maxSize: server.MaxDatagramPayload()}
		res.toLine = m.toLine(ceiling(1452) * 0.97)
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

// TestGoodput prints, per cell and row, the mean ± SD over n seeds.
func TestGoodput(t *testing.T) {
	t.Cleanup(func() { quic.SetMaxReceivePacketSize(0); exp.Set("") })
	n := 3
	if v, err := strconv.Atoi(os.Getenv("ROME_GOODPUT_N")); err == nil && v > 0 {
		n = v
	}
	rows := []row{hy2Row(), romeRow("Rome", false, false, false), romeRow("Rome+pmtu1500", true, false, false),
		romeRow("Rome+pmtu1500+ackdec", true, true, false), romeRow("Rome+pmtu1500+ackdec+nofullpad", true, true, true),
		romeAllOn()}
	cells := []struct {
		name string
		run  func(*testing.T, row, uint64) result
	}{
		{"up", func(t *testing.T, r row, s uint64) result { return bulk(t, r, s, true) }},
		{"down", func(t *testing.T, r row, s uint64) result { return bulk(t, r, s, false) }},
		// The lab's product client reads a TUN of MTU 1280: inner payloads of at most 1252 B.
		{"h3-tun1280", func(t *testing.T, r row, s uint64) result { return tunnel(t, r, s, 1280-ipv4UDP) }},
		// An inner path of 1500 B, as a TUN of MTU 1500 would give: the origin's PMTUD reaches 1452.
		{"h3-tun1500", func(t *testing.T, r row, s uint64) result { return tunnel(t, r, s, 0) }},
	}
	t.Logf("20 Mbit/s, 80 ms RTT, 1 BDP queue, 1500 B MTU, n=%d; Mbit/s of payload over 0-10 s, then the lab's windows after its 5 s warm-up; ceiling of 1452 B stream packets %.2f Mbit/s, of 1472 B %.2f",
		n, ceiling(1452), ceiling(1472))
	t.Logf("%-10s %-30s %11s %11s %11s %9s %9s %11s %9s %6s %5s", "cell", "row", "0-10s", "5-15s", "5-25s",
		"to line", "queue ms", "rev/data", "pl/wire", "lost", "size")
	only := os.Getenv("ROME_GOODPUT_CELLS") // e.g. "h3-tun1280,h3-tun1500"; empty: all
	for _, c := range cells {
		if only != "" && !strings.Contains(","+only+",", ","+c.name+",") {
			continue
		}
		for _, r := range rows {
			var g0, g10, g20, tl, q, rev, eff, lost []float64
			size := 0
			exp.Set(r.exp)
			for i := range n {
				res := c.run(t, r, uint64(1000+i))
				g0, g10, g20 = append(g0, res.early), append(g10, res.quick), append(g20, res.full)
				tl, q = append(tl, float64(res.toLine/time.Millisecond)), append(q, res.queueMs)
				rev = append(rev, float64(res.revPkts)/float64(max(res.dataPkts, 1)))
				eff = append(eff, float64(res.payload)/float64(max(res.wireData, 1)))
				lost = append(lost, float64(res.lost))
				size = res.maxSize
			}
			f := func(xs []float64, prec int) string {
				m, sd := meanSD(xs)
				return fmt.Sprintf("%.*f±%.*f", prec, m, prec, sd)
			}
			sort.Float64s(tl)
			t.Logf("%-10s %-30s %11s %11s %11s %9s %9s %11s %9s %6s %5d", c.name, r.name, f(g0, 2), f(g10, 2), f(g20, 2), f(tl, 0),
				f(q, 1), f(rev, 3), f(eff, 3), f(lost, 0), size)
		}
	}
}

// startupRun is one connection's start: time to line rate and goodput over the first 10 s after the request, cold
// or with careful resume armed from a previous connection on the same path (the relay's LOSSY-5 memory for a
// download, the client's for an upload: the largest window sampled while delivering, and the smoothed RTT).
type startupRun struct {
	toLine        time.Duration
	g1, g2, g10   float64 // Mbit/s over the first 1, 2 and 10 s
	lost          uint64
	queueMs       float64
	resumedWindow uint64
}

// startup runs a warm connection (when resume) for 8 s at rateBps, then the measured connection on the same path,
// whose rate is now laterBps.
func startup(t *testing.T, r row, seed uint64, up, resume bool, laterBps int64) (out startupRun) {
	synctest.Test(t, func(t *testing.T) {
		var p *sim.Path
		run := func(d time.Duration, arm func(*quic.Conn)) (*meter, *quic.Conn, uint64, time.Duration) {
			client, server, ln := connectLn(t, r, p)
			defer ln.Close()
			sender, receiver := server, client
			if up {
				sender, receiver = client, server
			}
			if arm != nil {
				arm(sender)
			}
			m := &meter{}
			accepted := make(chan *quic.Stream, 1)
			go func() {
				s, _ := receiver.AcceptStream(context.Background())
				accepted <- s
			}()
			st, err := sender.OpenStreamSync(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			m.start = time.Now()
			go pump(st, r.h3Data)
			go func() {
				if s := <-accepted; s != nil {
					drain(s, m, r.h3Data)
				}
			}()
			// The relay's sampler: the largest window while delivering, each second.
			var best uint64
			var rtt time.Duration
			for elapsed := time.Duration(0); elapsed < d; elapsed += time.Second {
				time.Sleep(time.Second)
				s := sender.ConnectionStats()
				if s.CongestionWindow > best {
					best, rtt = s.CongestionWindow, s.SmoothedRTT
				}
			}
			client.CloseWithError(0, "")
			server.CloseWithError(0, "")
			return m, sender, best, rtt
		}
		var arm func(*quic.Conn)
		if resume {
			p = path(seed + 100) // the remembered connection's path; only its window and RTT carry over
			_, _, cwnd, rtt := run(8*time.Second, nil)
			p.Endpoint(0).Close()
			p.Endpoint(1).Close()
			out.resumedWindow = cwnd
			arm = func(c *quic.Conn) { c.ArmCarefulResume(cwnd, rtt) }
			time.Sleep(time.Second)
		}
		p = path(seed)
		if laterBps != rateBps {
			imp := sim.Impairment{RateBps: laterBps, Delay: oneWay, Overhead: ipv4UDP, MaxPayload: mtu1500, Jitter: time.Millisecond}
			p.Set(imp, imp)
		}
		m, sender, _, _ := run(10*time.Second, arm)
		st := sender.ConnectionStats()
		out.g1, out.g2, out.g10 = m.goodput(0, time.Second), m.goodput(0, 2*time.Second), m.goodput(0, 10*time.Second)
		out.lost, out.queueMs = st.PacketsLost, float64(st.SmoothedRTT-st.MinRTT)/1e6
		out.toLine = m.toLine(ceiling(1452) * float64(laterBps) / rateBps)
		p.Endpoint(0).Close()
		p.Endpoint(1).Close()
		synctest.Wait()
	})
	return out
}

// TestStartup prints time to line rate and early goodput, cold and resumed, and resumed onto a path whose rate fell
// to a quarter since the remembered connection (the safety case: careful resume must retreat, not flood).
func TestStartup(t *testing.T) {
	t.Cleanup(func() { quic.SetMaxReceivePacketSize(0) })
	n := 3
	if v, err := strconv.Atoi(os.Getenv("ROME_GOODPUT_N")); err == nil && v > 0 {
		n = v
	}
	rome := romeAllOn()
	exp.Set(rome.exp)
	t.Cleanup(func() { exp.Set("") })
	cases := []struct {
		name   string
		r      row
		resume bool
		later  int64
	}{
		{"HY2-shape cold", hy2Row(), false, rateBps},
		{"Rome all-on cold", rome, false, rateBps},
		{"Rome all-on resumed", rome, true, rateBps},
		{"Rome resumed, rate now 5M", rome, true, rateBps / 4},
		{"HY2-shape cold, rate 5M", hy2Row(), false, rateBps / 4},
	}
	t.Logf("n=%d; limit (96.1 %% of the line from the first RTT) %.2f Mbit/s; to line = first 500 ms at 95 %% of it", n, ceiling(1452))
	t.Logf("%-5s %-28s %10s %11s %11s %11s %9s %9s %9s", "dir", "case", "to line", "0-1s", "0-2s", "0-10s", "lost", "queue ms", "window")
	for _, up := range []bool{true, false} {
		dir := "down"
		if up {
			dir = "up"
		}
		for _, c := range cases {
			var tl, g1, g2, g10, lost, q []float64
			var w uint64
			for i := range n {
				o := startup(t, c.r, uint64(2000+i), up, c.resume, c.later)
				tl, g1, g2, g10 = append(tl, float64(o.toLine/time.Millisecond)), append(g1, o.g1), append(g2, o.g2), append(g10, o.g10)
				lost, q, w = append(lost, float64(o.lost)), append(q, o.queueMs), o.resumedWindow
			}
			f := func(xs []float64, prec int) string {
				m, sd := meanSD(xs)
				return fmt.Sprintf("%.*f±%.*f", prec, m, prec, sd)
			}
			t.Logf("%-5s %-28s %10s %11s %11s %11s %9s %9s %9d", dir, c.name, f(tl, 0), f(g1, 2), f(g2, 2), f(g10, 2), f(lost, 0), f(q, 1), w)
		}
	}
}
