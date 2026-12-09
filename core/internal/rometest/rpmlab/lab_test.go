//go:build rpmlab

package rpmlab

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/romeclient"
)

// Working latency in process (R18): the product client's Session (carrier Q) and a real relay (cuventransport)
// through a user-space drop-tail bottleneck, the lab's RPM paths: 20 Mbit/s each way, 80 ms round trip, a FIFO of
// one BDP ("clean": the line's default queue) or of one second ("bloat"). As the lab's rpm and rpm-up cells: one
// bulk flow through the tunnel, and 1-byte round trips on a separate idle flow every 100 ms after the warm-up; the
// figure is 60 000 / the median round trip in ms. The limit is the path's base RTT: 750.
//
//	go test -tags rpmlab ./internal/rometest/rpmlab -run TestRPM -v -timeout 2h
//
// The loss paths (loss1, loss3, loss10) drop at random before the queue, as the lab's emulate link does. RPMLAB_ROWS
// picks rows by name, RPMLAB_ROW adds rows ("name:sender:exp;..."), RPMLAB_N sets the runs (3),
// RPMLAB_PATHS and RPMLAB_DIRS the cells.

const (
	labRate  = 20_000_000
	labOWD   = 40 * time.Millisecond
	labBDP   = labRate / 8 * int(2*labOWD) / int(time.Second)
	labWarm  = 5 * time.Second
	labWin   = 10 * time.Second
	probeGap = 100 * time.Millisecond
)

// row is one configuration: the relay's downlink sender and the experiment switches (process-wide, so they reach
// both ends: up-cc names the client's uplink sender).
type row struct {
	name, sender, exp string
}

var rows = []row{
	{"bbr1", "bbr1", "up-cc=bbr1"}, // as Hysteria 2's BBR: BBRv1 both ways
	{"today", "bbrq", ""},          // Rome's default: bbrq down, the fork's BBRv1 up
	{"drain", "bbrq", "up-cc=bbrq,cc-rttconfirm,cc-drain"},
	{"drain-qcap", "bbrq", "up-cc=bbrq,cc-rttconfirm,cc-drain,cc-qcap"},
	{"lt-drain", "losstol", "up-cc=losstol,cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-ptest"},
	{"lt-drain-qcap", "losstol", "up-cc=losstol,cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-ptest,cc-qcap"},
	// Carrier T's queues outside congestion control (TestRPMCarrierT).
	{"t-lowat", "bbrq", "t-lowat"},
	{"t-lowat-4k", "bbrq", "t-lowat=4096"},
	{"t-lowat-frame", "bbrq", "t-lowat,t-frame"},
	{"t-lowat4k-frame4k", "bbrq", "t-lowat=4096,t-frame=4096"},
	{"t-lowat4k-frame16k", "bbrq", "t-lowat=4096,t-frame=16384"},
}

// RPMLAB_ROW adds rows without editing this table: "name:sender:exp" each, separated by ";" (exp may hold commas).
func init() {
	for _, spec := range strings.Split(os.Getenv("RPMLAB_ROW"), ";") {
		if parts := strings.SplitN(spec, ":", 3); len(parts) == 3 {
			rows = append(rows, row{parts[0], parts[1], parts[2]})
		}
	}
}

func pick[T any](env string, all []T, name func(T) string) []T {
	v := os.Getenv(env)
	if v == "" {
		return all
	}
	var out []T
	for _, x := range all {
		if slices.Contains(strings.Split(v, ","), name(x)) {
			out = append(out, x)
		}
	}
	return out
}

func runs() int {
	if n, err := strconv.Atoi(os.Getenv("RPMLAB_N")); err == nil && n > 0 {
		return n
	}
	return 3
}

// lab is one relay with one user, an origin, and the path in front of the relay.
type lab struct {
	link    rome.Link
	origin  string
	path    *path
	tls     *tls.Config
	carrier romeclient.CarrierKind
	ns      string // carrier T's lab namespace
}

func newLab(t *testing.T, sender string, queue int) *lab {
	return newLabOn(t, sender, queue, romeclient.CarrierQ)
}

func newLabOn(t *testing.T, sender string, queue int, carrier romeclient.CarrierKind) *lab {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l := rome.Link{Name: "lab", SNI: "relay.test", Carriers: rome.CarrierQUIC, Hosts: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	sum := sha256.Sum256(der)
	l.Pin = sum[:]
	_, _ = rand.Read(l.KeyID[:])
	_, _ = rand.Read(l.Seed[:])
	users := filepath.Join(t.TempDir(), "rome-users")
	line := base64.RawURLEncoding.EncodeToString(l.KeyID[:]) + " " +
		base64.RawURLEncoding.EncodeToString(l.PrivateKey().Public().(ed25519.PublicKey)) + " \n"
	if err := os.WriteFile(users, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := cuventransport.NewRomeServer(cuventransport.RomeOptions{UsersFile: users, AllowPrivate: true,
		ResumeGrace: 30 * time.Second, QUICSender: sender})
	if err != nil {
		t.Fatal(err)
	}
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadBuffer(8 << 20)
		_ = c.SetWriteBuffer(8 << 20)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	udp, upstream := listen(), listen()
	rate, owd := int64(labRate), labOWD
	if labCur.owd > 0 {
		owd = labCur.owd
	}
	if labCur.police > 0 {
		rate = 50_000_000 // the policed path: a 10 Mbit/s policer on a 50 Mbit/s line
	}
	p := newPath(newBottleneck(rate, owd, queue), newBottleneck(rate, owd, queue))
	for _, b := range []*bottleneck{p.up, p.down} {
		b.loss = labCur.loss
		if labCur.police > 0 {
			b.police, b.burst = labCur.police/8, 30_000
		}
	}
	var tcp net.Listener
	var ns string
	if carrier == romeclient.CarrierT {
		// Carrier T over kernel TCP on a shaped IP link; the relay's TCP listener is in the lab namespace.
		tp := newTunPath(t, p, os.Getenv("RPMLAB_RELAY_TCP_CC"))
		tcp = tp.listenIn(t)
		ns = tp.ns
	} else if tcp, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, serverTLS, serverTLS,
			cuventransport.RelayConfig{Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort()},
			cuventransport.HTTPS3Options{Rome: server})
	}()
	t.Cleanup(func() {
		p.close()
		cancel()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
		}
	})
	if carrier == romeclient.CarrierT {
		a := tcp.Addr().(*net.TCPAddr)
		l.Port, l.Carriers, l.Hosts = uint16(a.Port), rome.CarrierTCP, []netip.Addr{netip.AddrFrom4([4]byte(a.IP.To4()))}
	} else {
		l.Port = uint16(p.forward(t, udp.LocalAddr().(*net.UDPAddr)).Port)
	}
	lb := &lab{link: l, path: p, tls: serverTLS, carrier: carrier, ns: ns}
	lb.origin = startOrigin(t)
	return lb
}

// startOrigin serves the lab's flows on loopback. A flow's first byte is its kind: 'D' sends without end, 'U'
// reads without end, 'E' answers each byte with one byte.
func startOrigin(t *testing.T) string {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				kind := make([]byte, 1)
				if _, err := io.ReadFull(c, kind); err != nil {
					return
				}
				switch kind[0] {
				case 'D':
					buf := make([]byte, 32<<10)
					for {
						if _, err := c.Write(buf); err != nil {
							return
						}
					}
				case 'U':
					_, _ = io.Copy(io.Discard, c)
				case 'E':
					b := make([]byte, 1)
					for {
						if _, err := io.ReadFull(c, b); err != nil {
							return
						}
						if _, err := c.Write(b); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// counter counts the bytes a bulk flow moved, with the time of each count.
type counter struct{ n atomic.Int64 }

// bulk runs one bulk flow over s until ctx ends: down reads what the origin sends, up writes to it.
func bulk(ctx context.Context, s *romeclient.Session, origin string, down bool, c *counter) error {
	conn, err := s.OpenTCP(ctx, origin)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = conn.Close() }()
	buf := make([]byte, 32<<10)
	if down {
		if _, err := conn.Write([]byte("D")); err != nil {
			return err
		}
		for {
			n, err := conn.Read(buf)
			c.n.Add(int64(n))
			if err != nil {
				return err
			}
		}
	}
	buf[0] = 'U'
	for {
		n, err := conn.Write(buf)
		c.n.Add(int64(n))
		if err != nil {
			return err
		}
	}
}

type rpmResult struct {
	rpm    float64
	median time.Duration
	p90    time.Duration
	mbit   float64
	probes int
	// qUp and qDown are the bottlenecks' median queues (ms) over the window, sampled every millisecond.
	qUp, qDown float64
}

// measureRPM is one run of the rpm (down) or rpm-up cell.
func measureRPM(t *testing.T, lb *lab, dir string) (rpmResult, error) {
	down := dir == "down"
	ctx, cancel := context.WithTimeout(context.Background(), labWarm+labWin+30*time.Second)
	defer cancel()
	s := romeclient.New(romeclient.Config{Link: lb.link, Tickets: romeclient.NewTicketStore(lb.link),
		Order: []romeclient.CarrierKind{lb.carrier}})
	defer s.Close()
	if err := s.Start(ctx); err != nil {
		return rpmResult{}, fmt.Errorf("start: %w", err)
	}
	probe, err := s.OpenTCP(ctx, lb.origin)
	if err != nil {
		return rpmResult{}, err
	}
	defer probe.Close()
	one := make([]byte, 1)
	if _, err := probe.Write([]byte("E")); err != nil {
		return rpmResult{}, err
	}
	if _, err := probe.Write(one); err == nil {
		_, err = io.ReadFull(probe, one) // the probe flow is open end to end before the load starts
	}
	if err != nil {
		return rpmResult{}, err
	}
	bctx, bcancel := context.WithCancel(ctx)
	defer bcancel()
	var c counter
	bulkErr := make(chan error, 1)
	if dir != "idle" {
		go func() { bulkErr <- bulk(bctx, s, lb.origin, down, &c) }()
	}
	select {
	case <-time.After(labWarm):
	case err := <-bulkErr:
		return rpmResult{}, fmt.Errorf("bulk: %w", err)
	}
	if os.Getenv("RPMLAB_SS") != "" && lb.ns != "" {
		go func() {
			time.Sleep(labWin / 2)
			out, _ := exec.Command("ss", "-tinm", "dst", lb.link.Hosts[0].String()).CombinedOutput()
			peer, _ := exec.Command("ip", "netns", "exec", lb.ns, "ss", "-tinm", "src", lb.link.Hosts[0].String()).CombinedOutput()
			t.Logf("client sockets:\n%s\nrelay sockets:\n%s", out, peer)
		}()
	}
	start, from := time.Now(), c.n.Load()
	stopSample := lb.path.sample()
	var rtts []time.Duration
	for time.Since(start) < labWin {
		t0 := time.Now()
		_ = probe.SetDeadline(t0.Add(5 * time.Second))
		if _, err := probe.Write(one); err != nil {
			return rpmResult{}, fmt.Errorf("probe: %w", err)
		}
		if _, err := io.ReadFull(probe, one); err != nil {
			return rpmResult{}, fmt.Errorf("probe: %w", err)
		}
		rtts = append(rtts, time.Since(t0))
		if d := probeGap - time.Since(t0); d > 0 {
			time.Sleep(d)
		}
	}
	mbit := float64(c.n.Load()-from) * 8 / time.Since(start).Seconds() / 1e6
	bcancel()
	qUp, qDown := stopSample()
	if dir != "idle" && mbit < labRate/1e6/10 {
		return rpmResult{}, fmt.Errorf("the bulk flow moved %.1f Mbit/s: the line was not loaded", mbit)
	}
	slices.Sort(rtts)
	med := rtts[len(rtts)/2]
	return rpmResult{rpm: 60_000 / (float64(med) / float64(time.Millisecond)), median: med,
		p90: rtts[len(rtts)*9/10], mbit: mbit, probes: len(rtts), qUp: qUp, qDown: qDown}, nil
}

type labPath struct {
	name   string
	queue  int
	loss   float64
	owd    time.Duration // one-way delay; 0: labOWD
	police float64       // bits per second of a token bucket before the queue; 0: none
}

var labPaths = []labPath{{name: "clean", queue: labBDP}, {name: "bloat", queue: labRate / 8},
	{name: "loss1", queue: labBDP, loss: 0.01}, {name: "loss3", queue: labBDP, loss: 0.03},
	{name: "loss10", queue: labBDP, loss: 0.10},
	{name: "rtt150", queue: labRate / 8 * 150 / 1000, owd: 75 * time.Millisecond},
	{name: "rtt300", queue: labRate / 8 * 300 / 1000, owd: 150 * time.Millisecond},
	{name: "policed", queue: 50_000_000 / 8 * 80 / 1000, police: 10_000_000}}

// labCur is the running path (newLabOn reads its loss, delay and policer; testRPM sets it per path).
var labCur labPath

func setExp(t *testing.T, csv string) {
	exp.Set(csv)
	t.Cleanup(func() { exp.Set("") })
}

func TestRPM(t *testing.T) { testRPM(t, romeclient.CarrierQ, "") }

// TestRPMCarrierT is TestRPM on carrier T, over forwardTCP: the queues outside congestion control.
func TestRPMCarrierT(t *testing.T) { testRPM(t, romeclient.CarrierT, "T ") }

func testRPM(t *testing.T, carrier romeclient.CarrierKind, tag string) {
	dirs := pick("RPMLAB_DIRS", []string{"idle", "down", "up"}, func(s string) string { return s })
	t.Cleanup(func() { labCur = labPath{} })
	for _, p := range pick("RPMLAB_PATHS", labPaths, func(p labPath) string { return p.name }) {
		labCur = p
		for _, dir := range dirs {
			for _, r := range pick("RPMLAB_ROWS", rows, func(r row) string { return r.name }) {
				t.Run(p.name+"/"+dir+"/"+r.name, func(t *testing.T) {
					setExp(t, r.exp)
					var rpms []float64
					var line string
					for i := 0; i < runs(); i++ {
						lb := newLabOn(t, r.sender, p.queue, carrier)
						res, err := measureRPM(t, lb, dir)
						lb.path.close()
						if err != nil {
							t.Errorf("run %d: %v", i, err)
							continue
						}
						rpms = append(rpms, res.rpm)
						line += fmt.Sprintf("  [%.0f: p50 %.1f p90 %.0f ms, queue p50 up %.1f down %.1f, rest %.1f ms, %.1f Mbit/s]",
							res.rpm, ms(res.median), ms(res.p90), res.qUp, res.qDown,
							ms(res.median)-ms(2*max(labOWD, p.owd))-res.qUp-res.qDown, res.mbit)
					}
					t.Logf(tag+"RPM %-5s %-4s %-14s median %4.0f of %.0f (n=%d)%s", p.name, dir, r.name, median(rpms), 60000/ms(2*max(labOWD, p.owd)), len(rpms), line)
				})
			}
		}
	}
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// --- fairness: one Rome download beside one CUBIC download (a plain QUIC connection) on a 1-BDP FIFO.

const (
	fairFor   = 40 * time.Second
	fairSkip  = 10 * time.Second
	fairQueue = labBDP
)

// startCompetitor serves a QUIC connection that sends without end with CUBIC, behind the lab's path.
func startCompetitor(t *testing.T, lb *lab) *net.UDPAddr {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadBuffer(8 << 20)
	_ = pc.SetWriteBuffer(8 << 20)
	tc := lb.tls.Clone()
	tc.NextProtos = []string{"rpmlab"}
	ln, err := quic.Listen(pc, tc, &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close(); _ = pc.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for c.SetInitialCongestionControl(newCubic()) != nil {
					if errors.Is(c.Context().Err(), context.Canceled) {
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				str, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				buf := make([]byte, 32<<10)
				for {
					if _, err := str.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	return lb.path.forward(t, pc.LocalAddr().(*net.UDPAddr))
}

func competitorDownload(ctx context.Context, addr *net.UDPAddr, c *counter) error {
	conn, err := quic.DialAddr(ctx, addr.String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"rpmlab"}},
		&quic.Config{MaxIdleTimeout: 30 * time.Second, MaxStreamReceiveWindow: 32 << 20, MaxConnectionReceiveWindow: 48 << 20})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := str.Write([]byte("go")); err != nil {
		return err
	}
	go func() { <-ctx.Done(); str.CancelRead(0) }()
	buf := make([]byte, 32<<10)
	for {
		n, err := str.Read(buf)
		c.n.Add(int64(n))
		if err != nil {
			return err
		}
	}
}

// TestFairness gives Rome's share of the line beside one CUBIC download that starts with it (s 10-40). A share of
// 0.5 is fair; HY2-brutal takes nearly all.
func TestFairness(t *testing.T) {
	for _, r := range pick("RPMLAB_ROWS", rows, func(r row) string { return r.name }) {
		t.Run(r.name, func(t *testing.T) {
			setExp(t, r.exp)
			var shares []float64
			var line string
			for i := 0; i < runs(); i++ {
				lb := newLab(t, r.sender, fairQueue)
				comp := startCompetitor(t, lb)
				share, rm, cm, err := fairRun(lb, comp)
				lb.path.close()
				if err != nil {
					t.Errorf("run %d: %v", i, err)
					continue
				}
				shares = append(shares, share)
				line += fmt.Sprintf("  [%.3f: Rome %.1f CUBIC %.1f Mbit/s]", share, rm, cm)
			}
			t.Logf("FAIR 1-BDP %-14s Rome share median %.3f (n=%d)%s", r.name, median(shares), len(shares), line)
		})
	}
}

func fairRun(lb *lab, comp *net.UDPAddr) (share, romeMbit, cubicMbit float64, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), fairFor+30*time.Second)
	defer cancel()
	s := romeclient.New(romeclient.Config{Link: lb.link, Tickets: romeclient.NewTicketStore(lb.link),
		Order: []romeclient.CarrierKind{romeclient.CarrierQ}})
	defer s.Close()
	if err := s.Start(ctx); err != nil {
		return 0, 0, 0, err
	}
	bctx, bcancel := context.WithCancel(ctx)
	defer bcancel()
	var rc, cc counter
	errs := make(chan error, 2)
	go func() { errs <- bulk(bctx, s, lb.origin, true, &rc) }()
	go func() { errs <- competitorDownload(bctx, comp, &cc) }()
	select {
	case <-time.After(fairSkip):
	case err := <-errs:
		return 0, 0, 0, err
	}
	r0, c0, t0 := rc.n.Load(), cc.n.Load(), time.Now()
	select {
	case <-time.After(fairFor - fairSkip):
	case err := <-errs:
		return 0, 0, 0, err
	}
	sec := time.Since(t0).Seconds()
	romeMbit, cubicMbit = float64(rc.n.Load()-r0)*8/sec/1e6, float64(cc.n.Load()-c0)*8/sec/1e6
	if romeMbit+cubicMbit < labRate/1e6/2 {
		return 0, 0, 0, fmt.Errorf("the two flows moved %.1f Mbit/s together", romeMbit+cubicMbit)
	}
	return romeMbit / (romeMbit + cubicMbit), romeMbit, cubicMbit, nil
}
