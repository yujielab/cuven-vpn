//go:build advlab

package wg

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// TestH3LossLab reproduces the matrix's in-tunnel HTTP/3 cell at 10 % loss in process: a Solomon client and relay
// (HTTPS/3 carrier) over advlab/emulate links (20 Mbit/s, 80 ms, random loss both ways), and an inner quic-go
// HTTP/3 bulk download from a server behind the WireGuard server, carried as raw IPv4/UDP packets through the
// tunnel. It logs each run's goodput and the carrier's capsule and datagram counts, and counts collapses (a run
// under H3LAB_COLLAPSE Mbit/s, 1 by default; the lab's collapsed runs were 0.34).
//
//	CUVEN_PERF=1 H3LAB_N=30 go test -tags advlab ./wg -run '^TestH3LossLab$' -count=1 -timeout 0 -v
//
// H3LAB_LOSS (0.10), H3LAB_SECONDS (10), H3LAB_COVER (1: 平衡, the app default; 0: off), H3LAB_CC (a TestCCLab
// controller: newreno by default; bbr1 is BBRv1 both ways, as 标准's bb1), H3LAB_INNER (the inner UDP payload, 1252).
func TestH3LossLab(t *testing.T) {
	perfRequire(t)
	n := envInt("H3LAB_N", 10)
	loss := 0.10
	if v, err := strconv.ParseFloat(os.Getenv("H3LAB_LOSS"), 64); err == nil {
		loss = v
	}
	measure := time.Duration(envInt("H3LAB_SECONDS", 10)) * time.Second
	collapse := 1.0
	if v, err := strconv.ParseFloat(os.Getenv("H3LAB_COLLAPSE"), 64); err == nil {
		collapse = v
	}
	level := cover.Balanced
	if os.Getenv("H3LAB_COVER") == "0" {
		level = cover.Off
	}
	saved := cuventransport.DownlinkSwitch
	cuventransport.DownlinkSwitch = ccDownlinkSwitch
	if os.Getenv("H3LAB_DOWN") == "losstol" { // a bb1 grant served by losstol, as CUVEN_R18_DOWN_LOSSTOL on a trm relay
		cuventransport.DownlinkSwitch = func(conn *quic.Conn, c cuventransport.NegBit) error {
			h3LabRelayConn.Store(conn)
			if c == cuventransport.NegBB1 {
				return conn.SetCongestionControl(solcc.LossTol())
			}
			return ccDownlinkSwitch(conn, c)
		}
	}
	t.Cleanup(func() { cuventransport.DownlinkSwitch = saved })
	ctrl := ccController{name: "newreno"}
	for _, c := range ccControllers() {
		if c.name == os.Getenv("H3LAB_CC") {
			ctrl = c
		}
	}
	collapsed := 0
	for i := range n {
		cfg := ccSymmetric(80*time.Millisecond, 20_000_000, loss)
		upLink, downLink := emulate.NewLink(cfg, uint64(2*i+101)), emulate.NewLink(cfg, uint64(2*i+102))
		var mbit float64
		var c string
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) {
			p := ccPath(ctrl, upLink, downLink, nil)
			p.level = level
			rc := &cuventransport.RelayCounters{}
			p.relayOptions = func(o *cuventransport.HTTPS3Options) { o.Counters = rc }
			env := perfStart(t, p)
			mbit = h3LossRun(t, env, 3*time.Second, measure)
			k := env.client.Counters()
			c = fmt.Sprintf("client capsules %d datagrams %d; relay capsules %d dropped %d; downlink bb1 %d withdrawn %d trm-lt %d",
				k.CapsulesSent, k.DatagramsSent, rc.CarrierCapsulesSent.Load(), rc.CarrierCapsuleDropped.Load(),
				rc.CarrierDownlinkBBR1.Load(), rc.CarrierDownlinkWithdrawn.Load(), rc.CCTrmLossTol.Load())
		})
		if mbit < collapse {
			collapsed++
		}
		t.Logf("run %2d: %6.2f Mbit/s  %s", i, mbit, c)
	}
	t.Logf("SUMMARY loss %.0f %%, n=%d: %d collapsed (< %.1f Mbit/s)", loss*100, n, collapsed, collapse)
}

// h3LabRelayConn is the relay's connection of the current run (the downlink switch stores it).
var h3LabRelayConn atomic.Pointer[quic.Conn]

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// h3LossRun serves an HTTP/3 bulk origin behind the WireGuard server and downloads from it through the tunnel.
func h3LossRun(t *testing.T, env *perfEnv, warm, measure time.Duration) float64 {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	client, server := netip.MustParseAddr(itestClient), netip.MustParseAddr(itestServer)
	serverPC := newTunPacketConn(ctx, netip.AddrPortFrom(server, 443), env.server.tun.inject,
		func(ctx context.Context) ([]byte, error) {
			select {
			case p := <-env.server.tun.egress:
				return p, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	clientPC := newTunPacketConn(ctx, netip.AddrPortFrom(client, 40000), env.client.WritePacket, env.client.ReadPacket)
	filler := make([]byte, 32<<10)
	// The lab's inner quic-go runs PMTUD on a real TUN of MTU 1280, so its packets grow to 1252 B of UDP payload;
	// this adapter is no *net.UDPConn (no PMTUD), so the size is set (H3LAB_INNER, default 1252).
	inner := uint16(envInt("H3LAB_INNER", 1252))
	innerConf := &quic.Config{InitialPacketSize: inner, DisablePathMTUDiscovery: true}
	var serverConn atomic.Pointer[quic.Conn]
	srv := &http3.Server{
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context { serverConn.Store(c); return ctx },
		TLSConfig:   http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{h3LabCert(t)}}),
		QUICConfig:  innerConf,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			for {
				if _, err := w.Write(filler); err != nil {
					return
				}
			}
		}),
	}
	go func() { _ = srv.Serve(serverPC) }()
	t.Cleanup(func() { _ = srv.Close() })
	var innerConn atomic.Pointer[quic.Conn]
	tr := &quic.Transport{Conn: clientPC}
	t.Cleanup(func() { _ = tr.Close() })
	h3 := &http3.Transport{
		QUICConfig:      innerConf,
		TLSClientConfig: &tls.Config{ServerName: "origin.lab", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, //nolint:gosec // lab origin
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			c, err := tr.DialEarly(ctx, net.UDPAddrFromAddrPort(netip.AddrPortFrom(server, 443)), tlsCfg, cfg)
			innerConn.Store(c)
			return c, err
		},
	}
	t.Cleanup(func() { _ = h3.Close() })
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://origin.lab/bulk", nil)
	reqCtx, reqCancel := context.WithTimeout(ctx, 20*time.Second)
	defer reqCancel()
	rsp, err := h3.RoundTrip(req.WithContext(reqCtx))
	if err != nil {
		t.Logf("h3 request: %v", err)
		cancel()
		return 0
	}
	defer rsp.Body.Close()
	var count atomic.Int64
	go func() {
		buf := make([]byte, 64<<10)
		for {
			k, err := rsp.Body.Read(buf)
			count.Add(int64(k))
			if err != nil {
				return
			}
		}
	}()
	time.Sleep(warm)
	from, begin := count.Load(), time.Now()
	time.Sleep(measure)
	mbit := float64(count.Load()-from) * 8 / time.Since(begin).Seconds() / 1e6
	if c := h3LabRelayConn.Load(); c != nil {
		st := c.ConnectionStats()
		t.Logf("outer relay: cwnd %d B, srtt %v, sent %d packets, lost %d", st.CongestionWindow, st.SmoothedRTT,
			st.PacketsSent, st.PacketsLost)
	}
	if c := serverConn.Load(); c != nil {
		st := c.ConnectionStats()
		t.Logf("inner sender: cwnd %d B, srtt %v, sent %d packets, lost %d, PTOs?", st.CongestionWindow, st.SmoothedRTT,
			st.PacketsSent, st.PacketsLost)
	}
	if c := innerConn.Load(); c != nil {
		st := c.ConnectionStats()
		t.Logf("inner: srtt %v minrtt %v rttvar %v, received %d packets, sent %d (lost %d)", st.SmoothedRTT, st.MinRTT,
			st.MeanDeviation, st.PacketsReceived, st.PacketsSent, st.PacketsLost)
	}
	cancel() // before the cleanups: the transports' read loops end with ctx
	return mbit
}

func h3LabCert(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"origin.lab"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tunPacketConn is a net.PacketConn over a tunnel end: it writes IPv4/UDP packets from local and reads those
// addressed to it. Packets that are not UDP to local are dropped.
type tunPacketConn struct {
	local net.UDPAddr
	addr  netip.AddrPort
	send  func([]byte) error
	in    chan []byte
	ctx   context.Context
	stop  context.CancelFunc
}

func newTunPacketConn(parent context.Context, local netip.AddrPort, send func([]byte) error,
	receive func(context.Context) ([]byte, error)) *tunPacketConn {
	ctx, stop := context.WithCancel(parent)
	c := &tunPacketConn{local: *net.UDPAddrFromAddrPort(local), addr: local, send: send, in: make(chan []byte, 4096), ctx: ctx, stop: stop}
	go func() {
		for {
			p, err := receive(ctx)
			if err != nil {
				return
			}
			if len(p) < 28 || p[0]>>4 != 4 || p[9] != 17 {
				continue
			}
			select {
			case c.in <- p:
			default: // a full receive queue drops, as a socket buffer would
			}
		}
	}()
	return c
}

func (c *tunPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case <-c.ctx.Done():
			return 0, nil, net.ErrClosed
		case p := <-c.in:
			ihl := int(p[0]&0x0f) * 4
			if len(p) < ihl+8 || netip.AddrFrom4([4]byte(p[16:20])) != c.addr.Addr() ||
				binary.BigEndian.Uint16(p[ihl+2:]) != c.addr.Port() {
				continue
			}
			src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), binary.BigEndian.Uint16(p[ihl:]))
			return copy(b, p[ihl+8:]), net.UDPAddrFromAddrPort(src), nil
		}
	}
}

func (c *tunPacketConn) WriteTo(b []byte, to net.Addr) (int, error) {
	dst := to.(*net.UDPAddr).AddrPort()
	p := make([]byte, 28+len(b))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	src4, dst4 := c.addr.Addr().As4(), dst.Addr().Unmap().As4()
	copy(p[12:16], src4[:])
	copy(p[16:20], dst4[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(p[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(p[20:], c.addr.Port())
	binary.BigEndian.PutUint16(p[22:], dst.Port())
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(b)))
	copy(p[28:], b)
	_ = c.send(p) // a packet the tunnel refuses (too large for its MTU) is lost, as on a TUN
	return len(b), nil
}

func (c *tunPacketConn) Close() error                     { c.stop(); return nil }
func (c *tunPacketConn) LocalAddr() net.Addr              { return &c.local }
func (c *tunPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *tunPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *tunPacketConn) SetWriteDeadline(time.Time) error { return nil }

// TestRTLossLab is the matrix's real-time UDP measure (fieldlab speed udp-rt) on the same in-process path: 250
// packets a second of 1000 B echoed by a server behind the WireGuard server; loss is the share without an echo within
// 1 s, jitter the echoes' round trip p95 − min, and the one-way delays (one clock: the server stamps its receive
// time) p50 and p99 each way. H3LAB_N runs; H3LAB_LOSS, H3LAB_CC, H3LAB_DOWN and the switches as TestH3LossLab.
func TestRTLossLab(t *testing.T) {
	perfRequire(t)
	n := envInt("H3LAB_N", 3)
	loss := 0.10
	if v, err := strconv.ParseFloat(os.Getenv("H3LAB_LOSS"), 64); err == nil {
		loss = v
	}
	saved := cuventransport.DownlinkSwitch
	cuventransport.DownlinkSwitch = ccDownlinkSwitch
	if os.Getenv("H3LAB_DOWN") == "losstol" {
		cuventransport.DownlinkSwitch = func(conn *quic.Conn, c cuventransport.NegBit) error {
			if c == cuventransport.NegBB1 {
				return conn.SetCongestionControl(solcc.LossTol())
			}
			return ccDownlinkSwitch(conn, c)
		}
	}
	t.Cleanup(func() { cuventransport.DownlinkSwitch = saved })
	ctrl := ccController{name: "newreno"}
	for _, c := range ccControllers() {
		if c.name == os.Getenv("H3LAB_CC") {
			ctrl = c
		}
	}
	var all [6][]float64 // loss %, jitter, up p50, up p99, down p50, down p99 (ms)
	for i := range n {
		cfg := ccSymmetric(80*time.Millisecond, 20_000_000, loss)
		upLink, downLink := emulate.NewLink(cfg, uint64(2*i+301)), emulate.NewLink(cfg, uint64(2*i+302))
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) {
			p := ccPath(ctrl, upLink, downLink, nil)
			p.level = cover.Balanced
			env := perfStart(t, p)
			r := rtRun(t, env, 2*time.Second, time.Duration(envInt("H3LAB_SECONDS", 10))*time.Second)
			for k := range all {
				all[k] = append(all[k], r[k])
			}
			t.Logf("run %2d: loss %5.2f %%  jitter %6.1f ms  up p50/p99 %5.1f/%6.1f ms  down p50/p99 %5.1f/%6.1f ms",
				i, r[0], r[1], r[2], r[3], r[4], r[5])
		})
	}
	t.Logf("SUMMARY loss %.0f %%, n=%d: loss %.2f %%  jitter %.1f ms  up p50/p99 %.1f/%.1f  down p50/p99 %.1f/%.1f (means)",
		loss*100, n, meanOfH3(all[0]), meanOfH3(all[1]), meanOfH3(all[2]), meanOfH3(all[3]), meanOfH3(all[4]), meanOfH3(all[5]))
}

// meanOfH3 is this file's mean helper; it is named apart from warm_loss_lab_test.go's always-compiled meanOf so the
// two do not redeclare when ./wg is built with -tags advlab (a latent collision since 9e1fc537, pre-dating R20).
func meanOfH3(v []float64) float64 {
	s := 0.0
	for _, x := range v {
		s += x
	}
	return s / float64(max(len(v), 1))
}

func rtRun(t *testing.T, env *perfEnv, warm, measure time.Duration) [6]float64 {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, server := netip.MustParseAddr(itestClient), netip.MustParseAddr(itestServer)
	serverPC := newTunPacketConn(ctx, netip.AddrPortFrom(server, 5004), env.server.tun.inject,
		func(ctx context.Context) ([]byte, error) {
			select {
			case p := <-env.server.tun.egress:
				return p, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	clientPC := newTunPacketConn(ctx, netip.AddrPortFrom(client, 40004), env.client.WritePacket, env.client.ReadPacket)
	go func() { // the echo: stamps its receive time
		buf := make([]byte, 2048)
		for {
			k, from, err := serverPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if k >= 20 {
				binary.BigEndian.PutUint64(buf[12:], uint64(time.Now().UnixNano()))
				_, _ = serverPC.WriteTo(buf[:k], from)
			}
		}
	}()
	const rate, size = 250, 1000
	total := int((warm + measure).Seconds() * rate)
	sent := make([]int64, total)
	type echo struct{ up, down, rtt float64 }
	got := make([]*echo, total)
	var mu sync.Mutex
	go func() {
		buf := make([]byte, 2048)
		for {
			k, _, err := clientPC.ReadFrom(buf)
			if err != nil {
				return
			}
			now := time.Now().UnixNano()
			if k < 20 {
				continue
			}
			i := int(binary.BigEndian.Uint32(buf))
			at, srv := int64(binary.BigEndian.Uint64(buf[4:])), int64(binary.BigEndian.Uint64(buf[12:]))
			mu.Lock()
			if i < total && got[i] == nil && now-at <= int64(time.Second) {
				got[i] = &echo{up: float64(srv-at) / 1e6, down: float64(now-srv) / 1e6, rtt: float64(now-at) / 1e6}
			}
			mu.Unlock()
		}
	}()
	dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(server, 5004))
	pkt := make([]byte, size)
	start := time.Now()
	for i := range total {
		if d := time.Until(start.Add(time.Duration(i) * time.Second / rate)); d > 0 {
			time.Sleep(d)
		}
		binary.BigEndian.PutUint32(pkt, uint32(i))
		now := time.Now().UnixNano()
		binary.BigEndian.PutUint64(pkt[4:], uint64(now))
		mu.Lock()
		sent[i] = now
		mu.Unlock()
		_, _ = clientPC.WriteTo(pkt, dst)
	}
	time.Sleep(time.Second)
	mu.Lock()
	defer mu.Unlock()
	first := int(warm.Seconds() * rate)
	var up, down, rtt []float64
	lost := 0
	for i := first; i < total; i++ {
		if got[i] == nil {
			lost++
			continue
		}
		up, down, rtt = append(up, got[i].up), append(down, got[i].down), append(rtt, got[i].rtt)
	}
	q := func(v []float64, p float64) float64 {
		if len(v) == 0 {
			return 0
		}
		s := slices.Clone(v)
		slices.Sort(s)
		return s[min(len(s)-1, int(p*float64(len(s))))]
	}
	return [6]float64{100 * float64(lost) / float64(total-first), q(rtt, 0.95) - q(rtt, 0), q(up, 0.5), q(up, 0.99), q(down, 0.5), q(down, 0.99)}
}
