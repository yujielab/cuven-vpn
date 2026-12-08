//go:build fieldlab && advlab && linux

package speed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// The UDP measures (shield, owner's goal: lossy UDP against Hysteria 2). A tunnel row carries the app's UDP as
// datagrams; a proxy row (Hysteria 2) through SOCKS5 UDP ASSOCIATE.
//
//	udp-rt   a constant-rate real-time flow (RTPackets per second, RTSize bytes: 2 Mbit/s) echoed by the origin;
//	         reported: the share of packets with no echo within RTDeadline (loss as the app sees it) and the echoes'
//	         round trips (jitter: p95 − min).
//	h3-down  an inner QUIC (HTTP/3) bulk download from the origin, goodput in Mbit/s.
const (
	OriginUDP  = 18200 // the echo port
	OriginH3   = 18201 // the HTTP/3 bulk server
	RTPackets  = 250   // per second
	RTSize     = 1000  // bytes per packet (RTP-sized video)
	RTDeadline = time.Second
)

// serveOriginUDP runs the echo and the HTTP/3 server until killed; ready is called once both listen.
func serveOriginUDP() error {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{Port: OriginUDP})
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, addr, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:n], addr)
		}
	}()
	h3conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: OriginH3})
	if err != nil {
		return err
	}
	cert, err := selfSignedCert()
	if err != nil {
		return err
	}
	srv := &http3.Server{
		TLSConfig:  http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		QUICConfig: originQUIC(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(h3PeerHeader, r.RemoteAddr) // the in-run proof that a proxy row crossed its proxy
			w.WriteHeader(http.StatusOK)
			for {
				if _, err := w.Write(filler); err != nil {
					return
				}
			}
		}),
	}
	go func() { _ = srv.Serve(h3conn) }()
	return nil
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "origin.lab"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"origin.lab"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// udpConn returns a packet connection to the origin's port and the address to write to: a plain socket for a
// tunnel row, a SOCKS5 UDP association for a proxy row.
func udpConn(ctx context.Context, job Job, port int) (net.PacketConn, net.Addr, error) {
	target := &net.UDPAddr{IP: job.Target.AsSlice(), Port: port}
	if job.Proxy == "" {
		pc, err := net.ListenUDP("udp", nil)
		return pc, target, err
	}
	var d net.Dialer
	ctrl, err := d.DialContext(ctx, "tcp", job.Proxy)
	if err != nil {
		return nil, nil, err
	}
	relay, err := socks5Associate(ctrl)
	if err != nil {
		ctrl.Close()
		return nil, nil, err
	}
	if relay.IP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(job.Proxy)
		relay.IP = net.ParseIP(host)
	}
	pc, err := net.ListenUDP("udp", nil)
	if err != nil {
		ctrl.Close()
		return nil, nil, err
	}
	return &socksUDP{UDPConn: pc, relay: relay, ctrl: ctrl}, target, nil
}

// socks5Associate asks the proxy on c for a UDP ASSOCIATE (RFC 1928 §4, no authentication) and returns its relay.
func socks5Associate(c net.Conn) (*net.UDPAddr, error) {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	var hello [2]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		return nil, err
	}
	if hello != [2]byte{5, 0} {
		return nil, fmt.Errorf("socks5: method %v", hello)
	}
	if _, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return nil, err
	}
	if head[1] != 0 {
		return nil, fmt.Errorf("socks5: UDP ASSOCIATE reply %d", head[1])
	}
	var ip net.IP
	switch head[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	default:
		return nil, errors.New("socks5: relay address type")
	}
	if _, err := io.ReadFull(c, ip); err != nil {
		return nil, err
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port[:]))}, nil
}

// socksUDP is a UDP socket speaking through a SOCKS5 association: each datagram carries the RFC 1928 §7 header.
type socksUDP struct {
	*net.UDPConn
	relay *net.UDPAddr
	ctrl  net.Conn // the association lives as long as this TCP connection
}

func (s *socksUDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	u, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("socks5: not a UDP address")
	}
	hdr := []byte{0, 0, 0}
	if ip4 := u.IP.To4(); ip4 != nil {
		hdr = append(append(hdr, 1), ip4...)
	} else {
		hdr = append(append(hdr, 4), u.IP.To16()...)
	}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(u.Port))
	if _, err := s.UDPConn.WriteTo(append(hdr, b...), s.relay); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *socksUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	buf := make([]byte, len(b)+262)
	for {
		n, _, err := s.UDPConn.ReadFrom(buf)
		if err != nil {
			return 0, nil, err
		}
		if n < 4 || buf[2] != 0 { // fragments are not used
			continue
		}
		var ip net.IP
		off := 4
		switch buf[3] {
		case 1:
			ip, off = net.IP(buf[4:8]), 8
		case 4:
			ip, off = net.IP(buf[4:20]), 20
		default:
			continue
		}
		if n < off+2 {
			continue
		}
		addr := &net.UDPAddr{IP: slices.Clone(ip), Port: int(binary.BigEndian.Uint16(buf[off:]))}
		return copy(b, buf[off+2:n]), addr, nil
	}
}

func (s *socksUDP) Close() error {
	s.ctrl.Close()
	return s.UDPConn.Close()
}

// realtime sends the constant-rate flow for job.Warm + job.Measure and reports, over the measure window only, the
// share of packets without an echo within RTDeadline (Result.Loss) and the echoes' round trips.
func realtime(ctx context.Context, job Job) (Result, error) {
	pc, target, err := udpConn(ctx, job, OriginUDP)
	if err != nil {
		return Result{}, err
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()
	start := time.Now()
	total := int(float64(RTPackets) * (job.Warm + job.Measure).Seconds())
	first := int(float64(RTPackets) * job.Warm.Seconds()) // packets before this are warm-up
	sent := make([]time.Time, total)
	var mu sync.Mutex
	rtts := make([]float64, total)
	got := make([]bool, total)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 4 {
				continue
			}
			i := int(binary.BigEndian.Uint32(buf))
			now := time.Now()
			mu.Lock()
			if i < total && !got[i] && !sent[i].IsZero() && now.Sub(sent[i]) <= RTDeadline {
				got[i] = true
				rtts[i] = float64(now.Sub(sent[i])) / float64(time.Millisecond)
			}
			mu.Unlock()
		}
	}()
	pkt := make([]byte, RTSize)
	interval := time.Second / RTPackets
	for i := range total {
		if d := time.Until(start.Add(time.Duration(i) * interval)); d > 0 {
			time.Sleep(d)
		}
		binary.BigEndian.PutUint32(pkt, uint32(i))
		mu.Lock()
		sent[i] = time.Now()
		mu.Unlock()
		if _, err := pc.WriteTo(pkt, target); err != nil {
			return Result{}, fmt.Errorf("real-time send: %w", err)
		}
	}
	time.Sleep(RTDeadline)
	mu.Lock()
	defer mu.Unlock()
	var lost int
	var kept []float64
	for i := first; i < total; i++ {
		if got[i] {
			kept = append(kept, rtts[i])
		} else {
			lost++
		}
	}
	n := total - first
	if n <= 0 || len(kept) == 0 {
		return Result{}, errors.New("no echo of the real-time flow")
	}
	return Result{End: time.Now().UnixNano(), Seconds: job.Measure.Seconds(), RTTs: kept,
		Loss: float64(lost) / float64(n)}, nil
}

// labQUIC starts both inner-QUIC ends at 1200-byte packets, as browsers do, so the first flight fits every
// tunnel's inner MTU (quic-go's 1280 default does not fit a 1280-byte L3 tunnel once IP+UDP headers are added).
func labQUIC() *quic.Config {
	c := &quic.Config{InitialPacketSize: 1200}
	if os.Getenv(h3Cap1200) == "1" {
		// Workload arm: the inner flow never sends more than 1200-byte packets (no path MTU discovery), so a proxy
		// that carries at most 1200-byte datagrams does not split each inner packet in two.
		c.DisablePathMTUDiscovery = true
	}
	return c
}

// The h3-down workload arms, set in the harness's environment and passed to the origin and the driver (h3Env).
const (
	h3Cap1200   = "CUVEN_H3_CAP1200"    // 1: inner QUIC packets stay at 1200 bytes, both ends
	h3OriginBBR = "CUVEN_H3_ORIGIN_BBR" // 1: the origin sends with BBRv1 instead of NewReno
)

// h3Env is the workload arms' variables for a role's environment.
func h3Env() (out []string) {
	for _, k := range []string{h3Cap1200, h3OriginBBR} {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// H3Workload describes the arms in force, for a cell's name and a scorecard's diagnostics.
func H3Workload() string {
	cc, size := "NewReno", "path MTU discovery on (packets grow past 1200 bytes)"
	if os.Getenv(h3OriginBBR) == "1" {
		cc = "BBRv1"
	}
	if os.Getenv(h3Cap1200) == "1" {
		size = "packets capped at 1200 bytes"
	}
	return "origin " + cc + ", " + size
}

// directLocal is the address this namespace would use to reach target without any proxy: what the origin sees when
// a download bypasses the row.
func directLocal(target net.Addr) net.IP {
	c, err := net.Dial("udp", target.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP
}

// h3Download fetches the origin's HTTP/3 bulk stream for job.Warm + job.Measure and reports the measure window's
// goodput.
func h3Download(ctx context.Context, job Job) (Result, error) {
	pc, target, err := udpConn(ctx, job, OriginH3)
	if err != nil {
		return Result{}, err
	}
	defer pc.Close()
	// R18 efficiency: quic-go sends with WriteMsgUDP straight on the socket when its Conn is an
	// OOBCapablePacketConn, and socksUDP embeds *net.UDPConn, so a proxy row's download left the namespace
	// without the SOCKS5 header and never crossed the proxy (it measured the bare path: 19.20 Mbit/s on the
	// clean 20 Mbit/s line, with the proxy's processes idle). Hand quic-go only the PacketConn methods.
	tr := &quic.Transport{Conn: quicConn(pc)}
	defer tr.Close()
	h3 := &http3.Transport{
		QUICConfig:      labQUIC(),
		TLSClientConfig: &tls.Config{ServerName: "origin.lab", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, //nolint:gosec // lab origin
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return tr.DialEarly(ctx, target, tlsCfg, cfg)
		},
	}
	defer h3.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://origin.lab/bulk", nil)
	if err != nil {
		return Result{}, err
	}
	rsp, err := h3.RoundTrip(req)
	if err != nil {
		return Result{}, fmt.Errorf("h3 request: %w", err)
	}
	defer rsp.Body.Close()
	if job.Proxy != "" {
		// In-run proof: through a proxy the origin must see the proxy's far end, never this namespace's own address.
		peer, _, _ := net.SplitHostPort(rsp.Header.Get(h3PeerHeader))
		if direct := directLocal(target); peer == "" || direct == nil || net.ParseIP(peer).Equal(direct) {
			return Result{}, fmt.Errorf("h3 download did not cross the proxy: the origin saw %q, this namespace is %v", peer, direct)
		}
	}
	var count int64
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := rsp.Body.Read(buf)
			mu := int64(n)
			countAdd(&count, mu)
			if err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case <-time.After(job.Warm):
	case err := <-done:
		return Result{}, fmt.Errorf("h3 download ended in warm-up: %w", err)
	}
	begin, from := time.Now(), countLoad(&count)
	select {
	case <-time.After(job.Measure):
	case err := <-done:
		return Result{}, fmt.Errorf("h3 download ended: %w", err)
	}
	end, to := time.Now(), countLoad(&count)
	window := end.Sub(begin).Seconds()
	return Result{End: end.UnixNano(), Seconds: window, Bytes: to - from, Mbit: float64(to-from) * 8 / window / 1e6}, nil
}

// h3PeerHeader carries the QUIC peer address the origin saw.
const h3PeerHeader = "X-Lab-Peer"

// originQUIC is labQUIC with the origin's sender arm.
func originQUIC() *quic.Config {
	c := labQUIC()
	c.CongestionControlBBR = os.Getenv(h3OriginBBR) == "1"
	return c
}

// packetOnly hides everything but net.PacketConn, so quic-go uses ReadFrom and WriteTo.
type packetOnly struct{ net.PacketConn }

// SetReadBuffer and SetWriteBuffer pass to the socket (quic-go asks for larger buffers); they do not make the
// connection OOB-capable.
func (p packetOnly) SetReadBuffer(n int) error {
	if s, ok := p.PacketConn.(*socksUDP); ok {
		return s.UDPConn.SetReadBuffer(n)
	}
	return nil
}

func (p packetOnly) SetWriteBuffer(n int) error {
	if s, ok := p.PacketConn.(*socksUDP); ok {
		return s.UDPConn.SetWriteBuffer(n)
	}
	return nil
}

// quicConn is the connection a quic.Transport may be given for pc: a SOCKS5 association only as packetOnly
// (TestH3DownloadCrossesProxy).
func quicConn(pc net.PacketConn) net.PacketConn {
	if s, ok := pc.(*socksUDP); ok {
		return packetOnly{s}
	}
	return pc
}

var countMu sync.Mutex

func countAdd(c *int64, n int64) { countMu.Lock(); *c += n; countMu.Unlock() }
func countLoad(c *int64) int64   { countMu.Lock(); defer countMu.Unlock(); return *c }

// RealtimeCells are the real-time flow's two cells: the app's loss in percent and its jitter (p95 − min round trip,
// ms), both lower-is-better.
func RealtimeCells(path Path, protocols []Protocol, set Settings) []fieldlab.Cell {
	loss := newCell("real-time UDP loss, "+path.Name, "packets of a 2 Mbit/s constant-rate flow with no echo within 1 s (%)", "%", false, path, protocols, set)
	jitter := newCell("real-time UDP jitter, "+path.Name, "the echoes' round trip, p95 − min (ms)", "ms", false, path, protocols, set)
	notRun := udpNotRun(protocols, preflight(path, protocols, set))
	prepare(&loss, notRun)
	prepare(&jitter, notRun)
	extra := map[[2]int]fieldlab.Run{}
	runCell(&loss, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var r Result
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: "udp-rt", Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute}
			var err error
			r, err = measure(b, s, job)
			return err
		})
		if err == nil && len(r.RTTs) > 0 {
			rt := slices.Clone(r.RTTs)
			slices.Sort(rt)
			extra[[2]int{k, i}] = result(Quantile(rt, 0.95)-rt[0], nil, 0)
		} else {
			extra[[2]int{k, i}] = result(0, err, 0)
		}
		return result(100*r.Loss, err, 0)
	})
	copyRuns(&loss, &jitter, extra)
	judge(&loss, path)
	judge(&jitter, path)
	return []fieldlab.Cell{loss, jitter}
}

// H3DownCell is the inner-QUIC download: an HTTP/3 bulk transfer from the origin through the row.
func H3DownCell(path Path, protocols []Protocol, set Settings) fieldlab.Cell {
	c := newCell("inner QUIC (HTTP/3) download, "+path.Name, "goodput of an HTTP/3 bulk download through the row", "Mbit/s", true, path, protocols, set)
	for i := range c.Rows {
		// What crosses the path here is the origin's QUIC flow as UDP datagrams, not an inner TCP (the rows' usual
		// Crossing text describes the TCP cells).
		c.Rows[i].Mode = "inner QUIC (" + H3Workload() + ") carried as UDP datagrams through the row"
	}
	prepare(&c, udpNotRun(protocols, preflight(path, protocols, set)))
	runCell(&c, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var v float64
		var relayCPU, clientCPU time.Duration
		var up, down emulate.Stats
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			defer func() { up, down = b.Up.Stats(), b.Down.Stats() }() // the links' counters over the whole session
			job := Job{Kind: "h3-down", Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute}
			cpu := windowCPU(job.Warm, job.Measure) // the relay's and the client's CPU over the measured window
			r, err := measure(b, s, job)
			v = r.Mbit
			relayCPU, clientCPU = cpu()
			return err
		})
		run := result(v, err, 0)
		if err == nil {
			run.Stats = &fieldlab.RunStats{Up: up, Down: down, ServerCPU: relayCPU, ClientCPU: clientCPU}
		}
		return run
	})
	judge(&c, path)
	return c
}

// UDPless is a row that cannot carry the app's UDP (a proxy reached through SOCKS5 CONNECT only): NoUDP says why.
// The UDP cells report it as not run with that reason, never as a failure.
type UDPless interface{ NoUDP() string }

func udpNotRun(protocols []Protocol, notRun map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range notRun {
		out[k] = v
	}
	for _, p := range protocols {
		if u, ok := p.(UDPless); ok && u.NoUDP() != "" && out[p.Name()] == "" {
			out[p.Name()] = u.NoUDP()
		}
	}
	return out
}

// UDPCleanPaths are the UDP cells' clean references: 20 Mbit/s 80 ms without loss, and the same line behind a 1 s
// drop-tail FIFO (bloat), where a controller change on the lossy paths must not cost anything.
func UDPCleanPaths() []Path {
	bloat := symmetric("bloat 1 s FIFO, 80ms", 80*time.Millisecond, 20*mbit, 0, nil)
	bloat.Up.QueueBytes, bloat.Down.QueueBytes = 20*mbit/8, 20*mbit/8
	return []Path{symmetric("0 % loss, 80ms", 80*time.Millisecond, 20*mbit, 0, nil), bloat}
}

// UDPPaths are the UDP cells' paths: 20 Mbit/s, random loss of 1, 3 and 10 % both ways, at 80 and 200 ms RTT.
func UDPPaths() []Path {
	var out []Path
	if os.Getenv("CUVEN_FIELDLAB_UDP_GE") == "1" {
		// Bursty loss (Gilbert-Elliott): the page cells' ≈1.9 % and a 10 %-mean one (bad state 20 % of the time,
		// losing half its packets).
		ge10 := &emulate.GilbertElliott{PGoodToBad: 0.0625, PBadToGood: 0.25, LossBad: 0.5}
		out = append(out, symmetric("bursty (GE ≈ 1.9 %), 80ms", 80*time.Millisecond, 20*mbit, 0, bursty),
			symmetric("bursty (GE ≈ 10 %), 80ms", 80*time.Millisecond, 20*mbit, 0, ge10))
	}
	for _, rtt := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond} {
		for _, loss := range []float64{0.01, 0.03, 0.10} {
			out = append(out, symmetric(fmt.Sprintf("%g %% loss, %v", 100*loss, rtt), rtt, 20*mbit, loss, nil))
		}
	}
	return out
}
