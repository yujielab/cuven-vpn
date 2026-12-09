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
// SOLOMON_GOODPUT_CELLS=h3,down; SOLOMON_GOODPUT_EXP sets Rome's experiment set, which romecc reads).
//
// The HY2 row's relay has a 208 KiB socket buffer towards the origin, drop-tail; Hysteria's SendDatagram blocks at
// 32 waiting, as quic-go's does. Without that buffer (SendDatagram straight from the origin's writes, which then
// never lose a packet at the relay) the row reads 17.33±0.01 (n=3); the lab measured 16.90 (n=10).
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
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"github.com/yujielab/cuven-vpn/core/internal/sim"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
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
	codelShare     float64           // the relay queue's CoDel target as a share of the RTT (0: sendq's 5 %)
	noSocket       bool              // HY2: SendDatagram straight from the origin's writes (no socket buffer)
	tun            int               // the TUN's MTU (0: tunMTU)
	pmtu1500       bool              // quic-go patch 41 on the carrier: 1472 B packets, fast PMTUD (Rome's pmtu1500)
	// UDP-TERM (solomon-udpterm): the relay terminates the inner UDP flow, so a tunnel packet is the HTTP Datagram
	// prefix, the envelope and udpterm bytes of flow ID before the inner UDP payload: no WireGuard, no inner IPv4+UDP
	// header, no padding to 16. 0: the WireGuard path.
	udpterm int
	// fecHeader is what loss repair adds to every UDP-TERM packet while its gate is on (the SeqData header and the
	// envelope's kind byte); the gate is off on a clean path, so the clean rows leave it 0 and this row bounds the cost
	// of a gate held on (no repairs: their share is the level's Repairs/Step on top).
	fecHeader int
	// innerMax is the largest inner UDP payload a UDP-TERM row carries (0: whatever the datagram room takes; the
	// inner PMTUD finds it). The client's TUN of 1280 limits it to 1252 B.
	innerMax int
	// envelope is the bytes a UDP-TERM datagram's envelope adds (21: version 4; 0: QUIC's own protection only).
	envelope int
}

// prefix is the bytes before the inner payload in one tunnel datagram.
func (r row) prefix() int {
	if r.udpterm > 0 {
		return 2 + r.envelope + r.udpterm + r.fecHeader
	}
	return solomonPrefix
}

func (r row) tunMTU() int {
	if r.tun > 0 {
		return r.tun
	}
	return tunMTU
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

// solomonRomeCC is 标准 with Rome's losstol flavour (CUVEN_R18_TRMCC=rome) (romecc: bbrq's PROBE_RTT at 0.75 BDP, phase-aware floor) as the
// TCP-TERM downlink controller.
func solomonRomeCC() row {
	r := solomonShipped()
	r.name = "Solomon trm rome-losstol"
	r.cc = "rome-losstol"
	return r
}

// solomonFinal is every solomon-goodput switch: the lean wire, CUVEN_R18_CODEL_SHARE=0.25, CUVEN_R18_TRMCC=rome-lowq
// (connection-wide, so the datagrams ride it too). solomonFinalAckDec adds the relay's -quic-ack-decimation.
func solomonFinal() row {
	r := solomonLean()
	r.name = "Solomon final (all switches)"
	r.codelShare, r.cc = 0.25, "rome-lowq"
	return r
}

// solomonFinalMTU is solomonFinal on a TUN of mtu with patch 41's 1472 B carrier packets.
func solomonFinalMTU(mtu int) row {
	r := solomonFinal()
	r.name, r.tun, r.pmtu1500 = fmt.Sprintf("Solomon final, TUN %d", mtu), mtu, true
	return r
}

// solomonFinalSolcc is solomonFinal with cc's solcc drain+confirm in place of CUVEN_R18_TRMCC.
func solomonFinalSolcc() row {
	r := solomonFinal()
	r.name, r.cc = "final, solcc in place of TRMCC", "solcc-lowq"
	return r
}

func solomonFinalAckDec() row {
	r := solomonFinal()
	r.name, r.server.AckDecimation = "Solomon final + ackdec", true
	return r
}

// udpTerm is solomonFinal with UDP-TERM's framing (flow ID bytes: flow), inner payloads up to innerMax.
func udpTerm(name string, base row, flow, fecHeader, innerMax int) row {
	r := base
	r.name, r.udpterm, r.fecHeader, r.innerMax, r.envelope = name, flow, fecHeader, innerMax, 21
	return r
}

// noEnvelope carries r's UDP-TERM datagrams with no envelope of their own (QUIC's protection only, as HY2 and Rome).
func noEnvelope(r row) row {
	r.envelope = 0
	return r
}

func hy2NoSocket() row {
	r := hy2Row()
	r.name, r.noSocket = "HY2-shape, no socket", true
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
	queueMs  float64 // queueSampler's mean over the window
	payload  uint64
	wireData uint64
	lost     uint64
	drops    uint64 // the relay's send path: Solomon's queue (overflow + CoDel), Hysteria's socket buffer
}

// queueSampler averages the sender's latest RTT less its minimum, every 100 ms over the measure window: the queueing
// delay the transfer adds, at the bottleneck and in the relay's queue.
type queueSampler struct {
	mu  sync.Mutex
	sum time.Duration
	n   int
}

func sampleQueue(c *quic.Conn) *queueSampler {
	q := &queueSampler{}
	go func() {
		time.Sleep(warm)
		for elapsed := time.Duration(0); elapsed < measure; elapsed += bin {
			s := c.ConnectionStats()
			q.mu.Lock()
			q.sum += s.LatestRTT - s.MinRTT
			q.n++
			q.mu.Unlock()
			time.Sleep(bin)
		}
	}()
	return q
}

func (q *queueSampler) ms() float64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return float64(q.sum) / float64(max(q.n, 1)) / 1e6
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

// pathLoss is the random loss on both directions (SOLOMON_GOODPUT_LOSS, percent; default 0: the clean cells).
var pathLoss = func() float64 {
	v, _ := strconv.ParseFloat(os.Getenv("SOLOMON_GOODPUT_LOSS"), 64)
	return v / 100
}()

func path(seed uint64) *sim.Path {
	imp := sim.Impairment{RateBps: rateBps, Delay: oneWay, Overhead: ipv4UDP, MaxPayload: mtu1500, Jitter: time.Millisecond,
		Loss: pathLoss}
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
	cc := r.client.Clone()
	quic.SetMaxReceivePacketSize(0)
	if r.pmtu1500 {
		quic.SetMaxReceivePacketSize(1472)
		sc.MaxPacketSize, sc.FastPMTUD = 1472, true
		cc.MaxPacketSize, cc.FastPMTUD = 1472, true
	}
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
	client, err = quic.Dial(context.Background(), dfEndpoint{p.Endpoint(0)}, p.Endpoint(0).RemoteAddr(), clientTLS, cc)
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	if server == nil {
		t.Fatal("not accepted")
	}
	switch r.cc {
	case "losstol":
		install(t, server, police.Wrap(losstol.NewQUIC()))
	case "rome-losstol":
		install(t, server, police.Wrap(romecc.New(romecc.LossTol)))
	case "solcc-lowq": // cc's CUVEN_R18_SOLCC=drain+confirm on Solomon's own losstol
		solcc.Set(&solcc.Options{Drain: true, Confirm: true})
		install(t, server, police.Wrap(solcc.LossTol()))
		solcc.Set(nil)
	case "rome-lowq": // CUVEN_R18_TRMCC=rome-lowq
		install(t, server, police.Wrap(romecc.NewLossTolerant(romecc.Options{Drain: true, RTTConfirm: true})))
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
		qs := sampleQueue(server)
		go pump(st)
		go func() {
			if s := <-accepted; s != nil {
				drain(s, m)
			}
		}()
		time.Sleep(duration)
		stats := server.ConnectionStats()
		_, after := p.Stats()
		res = result{full: m.goodput(warm, duration), queueMs: qs.ms(),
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
	// The relay's send path (relay only): Solomon's session queue (sendq, CoDel, as h3EnvelopeConn), Hysteria's
	// socket buffer (drop-tail); a writer goroutine hands them to quic-go, whose SendDatagram blocks at 32 waiting.
	queue *sendq.Queue
	sock  chan []byte
}

// hy2SocketPackets is the Hysteria server's UDP receive buffer towards the origin: Linux's default 208 KiB.
const hy2SocketPackets = 212992 / 1400

func (d *tunnelConn) send(msg []byte) {
	switch {
	case d.queue != nil:
		d.queue.PushData(msg)
	case d.sock != nil:
		select {
		case d.sock <- msg:
		default:
			d.overflow.Add(1)
		}
	default:
		_ = d.conn.SendDatagram(msg)
	}
}

func (d *tunnelConn) writeLoop() {
	var rttUpdated time.Time
	for {
		var msg []byte
		if d.queue != nil {
			m, _, ok := d.queue.Pop(d.ctx.Done())
			if !ok {
				return
			}
			if now := time.Now(); now.Sub(rttUpdated) >= sendq.RTTUpdate {
				rttUpdated = now
				d.queue.SetRTT(d.conn.ConnectionStats().SmoothedRTT)
			}
			msg = m
		} else {
			select {
			case msg = <-d.sock:
			case <-d.ctx.Done():
				return
			}
		}
		_ = d.conn.SendDatagram(msg)
		if d.queue != nil {
			d.queue.Written()
		}
	}
}

type tunAddr struct{}

func (tunAddr) Network() string { return "tun" }
func (tunAddr) String() string  { return "tun" }

func newTunnelConn(c *quic.Conn, r row, relay bool, seed uint64) *tunnelConn {
	ctx, cancel := context.WithCancel(context.Background())
	d := &tunnelConn{conn: c, r: r, relay: relay, in: make(chan []byte, 4096), ctx: ctx, cancel: cancel,
		frags: map[uint16][][]byte{}, rng: rand.New(rand.NewPCG(seed, 7))}
	if relay {
		switch {
		case r.noSocket:
		case r.solomon:
			d.queue = sendq.New(1024, 4) // h3DataQueue, h3CoverQueue
			d.queue.SetTargetShare(r.codelShare)
		default:
			d.sock = make(chan []byte, hy2SocketPackets)
		}
		if d.queue != nil || d.sock != nil {
			go d.writeLoop()
		}
	}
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
			d.deliver(data[d.r.prefix() : d.r.prefix()+n])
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
	if d.r.solomon && d.r.udpterm > 0 {
		if d.r.innerMax > 0 && len(b) > d.r.innerMax {
			return len(b), nil // the client's TUN (the inner PMTUD's probes)
		}
		envelope := d.r.envelope + d.r.udpterm + d.r.fecHeader + len(b)
		if d.relay && d.r.bucketDown {
			envelope = cuventransport.BucketSize(d.rng.Uint64(), envelope, min(room-2, cuventransport.MaxDatagramSize))
		}
		size := 2 + envelope
		if size > room {
			d.overflow.Add(1) // also the inner PMTUD's probes over the room
			return len(b), nil
		}
		msg := make([]byte, size)
		msg[0], msg[1] = byte(len(b)>>8), byte(len(b))
		copy(msg[d.r.prefix():], b)
		d.send(msg)
		return len(b), nil
	}
	if d.r.solomon {
		tun := d.r.tunMTU()
		if len(b)+ipv4UDP > tun {
			return len(b), nil // the TUN drops it (the inner PMTUD's probes)
		}
		inner := min((len(b)+ipv4UDP+15)/16*16, tun) // WireGuard's padding to 16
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
		d.send(msg)
		return len(b), nil
	}
	room -= hy2Prefix
	count := max(1, (len(b)+room-1)/room)
	for i := range count {
		part := b[i*len(b)/count : (i+1)*len(b)/count]
		msg := make([]byte, hy2Prefix+len(part))
		msg[0], msg[1], msg[2], msg[3] = byte(d.pktID>>8), byte(d.pktID), byte(i), byte(count)
		copy(msg[hy2Prefix:], part)
		d.send(msg)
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
		want := 2 + 21 + 32 + r.tunMTU()
		if r.udpterm > 0 {
			want = r.prefix() + r.innerMax
			if r.innerMax == 0 {
				want = r.prefix() + 1252
			}
		}
		for i := 0; i < 300 && min(client.MaxDatagramPayload(), server.MaxDatagramPayload()) < want; i++ {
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
		qs := sampleQueue(origin)
		go pump(st)
		go func() {
			if s := <-got; s != nil {
				drain(s, m)
			}
		}()
		time.Sleep(duration)
		stats := server.ConnectionStats()
		_, after := p.Stats()
		res = result{full: m.goodput(warm, duration), queueMs: qs.ms(),
			payload: uint64(m.bytes(0, duration)), wireData: after.BytesDelivered - before.BytesDelivered,
			lost: stats.PacketsLost}
		res.drops = uint64(inS.overflow.Load())
		if inS.queue != nil {
			o, c := inS.queue.Drops()
			res.drops += o + c
		}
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
	exp.Set(os.Getenv("SOLOMON_GOODPUT_EXP")) // Rome's -rome-exp switches, which the Rome-flavoured controller reads
	t.Cleanup(func() { exp.Set("") })
	n := 3
	if v, err := strconv.Atoi(os.Getenv("SOLOMON_GOODPUT_N")); err == nil && v > 0 {
		n = v
	}
	cells := []struct {
		name string
		run  func(*testing.T, row, uint64) result
		rows []row
	}{
		{"h3", h3Down, []row{hy2Row(), hy2NoSocket(), solomonShipped(), solomonNoFullPad(), solomonLean(), solomonFinal(), solomonFinalSolcc(), solomonFinalMTU(1376)}},
		{"h3term", h3Down, []row{
			udpTerm("UDP-TERM shipped pad, 1252", solomonShipped(), 2, 0, 1252),
			udpTerm("UDP-TERM lean, 1252", solomonFinal(), 2, 0, 1252),
			udpTerm("UDP-TERM lean, 1252, gate on", solomonFinal(), 2, 6, 1252),
			udpTerm("UDP-TERM lean, room", solomonFinal(), 2, 0, 0),
			udpTerm("UDP-TERM lean, 1472, room", solomonFinalMTU(1280), 2, 0, 0),
			udpTerm("UDP-TERM lean, 1472, room, 1 B", solomonFinalMTU(1280), 1, 0, 0),
			noEnvelope(udpTerm("UDP-TERM no envelope, 1252", solomonFinal(), 2, 0, 1252)),
			noEnvelope(udpTerm("UDP-TERM no envelope, 1472, room", solomonFinalMTU(1280), 2, 0, 0)),
		}},
		{"down", bulkDown, []row{hy2Row(), solomonShipped(), solomonRomeCC(), solomonFinal(), solomonFinalSolcc()}},
	}
	lean := solomonPrefix + tunMTU + 26
	t.Logf("20 Mbit/s, 80 ms RTT, %.0f %% loss, 1 BDP queue, n=%d; ceilings: stream 1452 B %.2f; h3 in a 1280 TUN shipped (1452 B) %.2f, lean (%d B) %.2f",
		pathLoss*100, n, streamCeiling(1452), h3Ceiling(1452), lean, h3Ceiling(lean))
	t.Logf("%-5s %-24s %12s %10s %12s %8s %8s", "cell", "row", "5-25s Mbit/s", "queue ms", "pl/wire", "lost", "drops")
	only := os.Getenv("SOLOMON_GOODPUT_CELLS")
	for _, c := range cells {
		if only != "" && !strings.Contains(","+only+",", ","+c.name+",") {
			continue
		}
		for _, r := range c.rows {
			var g, q, eff, lost, drops []float64
			for i := range n {
				res := c.run(t, r, uint64(1000+i))
				g, q = append(g, res.full), append(q, res.queueMs)
				eff = append(eff, float64(res.payload)/float64(max(res.wireData, 1)))
				lost, drops = append(lost, float64(res.lost)), append(drops, float64(res.drops))
			}
			f := func(xs []float64, prec int) string {
				m, sd := meanSD(xs)
				return fmt.Sprintf("%.*f±%.*f", prec, m, prec, sd)
			}
			t.Logf("%-5s %-24s %12s %10s %12s %8s %8s", c.name, r.name, f(g, 2), f(q, 1), f(eff, 3), f(lost, 0), f(drops, 0))
		}
	}
}

// TestSolomonCoDelSweep prints the final row's in-tunnel h3 against the relay queue's CoDel target
// (SOLOMON_GOODPUT_SHARES, shares of the RTT; default 0,0.125,0.25,0.5), under SOLOMON_GOODPUT_EXP.
func TestSolomonCoDelSweep(t *testing.T) {
	exp.Set(os.Getenv("SOLOMON_GOODPUT_EXP"))
	t.Cleanup(func() { exp.Set("") })
	n := 3
	if v, err := strconv.Atoi(os.Getenv("SOLOMON_GOODPUT_N")); err == nil && v > 0 {
		n = v
	}
	shares := "0,0.125,0.25,0.5"
	if v := os.Getenv("SOLOMON_GOODPUT_SHARES"); v != "" {
		shares = v
	}
	t.Logf("%-28s %12s %10s %8s %8s", "row", "5-25s Mbit/s", "queue ms", "lost", "drops")
	for _, sh := range strings.Split(shares, ",") {
		share, err := strconv.ParseFloat(sh, 64)
		if err != nil {
			t.Fatal(err)
		}
		r := solomonFinal()
		r.codelShare = share
		var g, q, lost, drops []float64
		for i := range n {
			res := h3Down(t, r, uint64(1000+i))
			g, q = append(g, res.full), append(q, res.queueMs)
			lost, drops = append(lost, float64(res.lost)), append(drops, float64(res.drops))
		}
		f := func(xs []float64, prec int) string {
			m, sd := meanSD(xs)
			return fmt.Sprintf("%.*f±%.*f", prec, m, prec, sd)
		}
		t.Logf("%-28s %12s %10s %8s %8s", fmt.Sprintf("final, CoDel target %.3f RTT", share), f(g, 2), f(q, 1),
			f(lost, 0), f(drops, 0))
	}
}
