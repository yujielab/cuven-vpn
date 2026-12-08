//go:build solcclab

package cclab

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// Solomon's carrier controllers on the real QUIC stack (the fork's quic-go, real UDP sockets, real timers) through a
// user-space drop-tail bottleneck, the lab's paths: 20 Mbit/s each way, 80 ms round trip, a FIFO of one BDP ("clean")
// or one second ("bloat"), optionally with random loss before the queue and ACK aggregation on the return path.
// The sender installs the controller solcc makes (patch 19's SetCongestionControl), as the client (upload) and the
// relay (download) do. One bulk stream, and 1-byte round trips on a second stream of the same connection every
// 100 ms after the warm-up (the lab's rpm cells: an idle TCP flow beside the bulk one is a second trm stream on
// the same carrier). RPM = 60 000 / the median round trip in ms; the limit is the base RTT's 750.
//
// What it leaves out: the WireGuard and TCP-TERM layers (their buffers and the inner TCP), padding and the envelope.
// It measures what the carrier's controller does to the bottleneck's queue.
//
//	go test -tags solcclab ./internal/soltest/cclab -run TestCCLab -v -timeout 2h
//
// CCLAB_ROWS picks rows, CCLAB_N sets the runs (3), CCLAB_CELLS picks cells by name.

const (
	labRate  = 20_000_000
	labOWD   = 40 * time.Millisecond
	labBDP   = labRate / 8 * int(2*labOWD) / int(time.Second)
	labWarm  = 5 * time.Second
	labWin   = 10 * time.Second
	probeGap = 100 * time.Millisecond
)

type row struct {
	name, opts string
	lossTol    bool // the loss-tolerant controller (TCP 加速's upload, the relay's -trm-cc losstol) rather than BBRv1
	cubic      bool // the competing CUBIC flow's controller instead (reference)
}

var rows = []row{
	{name: "std-bbr1", opts: ""},                   // shipped 标准 download (bb1); HY2-bbr's sender
	{name: "std-losstol", opts: "", lossTol: true}, // shipped 标准 upload
	{name: "dc-bbr1", opts: "drain,confirm"},       // drain + confirm
	{name: "dc-losstol", opts: "drain+confirm+ltmax=40+ltpolice+ltfast", lossTol: true},
}

type cell struct {
	name   string
	queue  int
	loss   float64
	aggr   time.Duration
	upload bool
}

var cells = []cell{
	{name: "bloat-up", queue: labRate / 8, upload: true},
	{name: "bloat-down", queue: labRate / 8},
	{name: "clean-up", queue: labBDP, upload: true},
	{name: "clean-down", queue: labBDP},
	{name: "bloat-up-aggr5", queue: labRate / 8, aggr: 5 * time.Millisecond, upload: true},
	{name: "loss10-down", queue: labBDP, loss: 0.10},
	{name: "loss20-down", queue: labBDP, loss: 0.20},
	{name: "loss30-down", queue: labBDP, loss: 0.30},
	{name: "loss3-up", queue: labBDP, loss: 0.03, upload: true},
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
	if n, err := strconv.Atoi(os.Getenv("CCLAB_N")); err == nil && n > 0 {
		return n
	}
	return 3
}

func (r row) make() congestion.Controller {
	if r.cubic {
		return newCubic()
	}
	o := solcc.Parse(r.opts, "")
	solcc.Set(&o)
	defer solcc.Set(nil)
	if r.lossTol {
		return solcc.LossTol()
	}
	return solcc.BBRv1()
}

func tlsConfigs(t testing.TB) (server, client *tls.Config) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"cclab"}}
	client = &tls.Config{InsecureSkipVerify: true, ServerName: "relay.test", NextProtos: []string{"cclab"}}
	return server, client
}

var quicConf = &quic.Config{
	InitialStreamReceiveWindow:     8 << 20,
	MaxStreamReceiveWindow:         32 << 20,
	InitialConnectionReceiveWindow: 8 << 20,
	MaxConnectionReceiveWindow:     64 << 20,
	MaxIdleTimeout:                 30 * time.Second,
}

// result is one run.
type result struct {
	rpm, mbps, queueMs float64
	lost               int
}

// install switches conn to ctrl, retrying while patch 19 refuses (a client before its handshake is confirmed).
func install(t testing.TB, conn *quic.Conn, ctrl congestion.Controller) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := conn.SetCongestionControl(ctrl)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("SetCongestionControl: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// runOne runs a cell once with r's controller on the bulk sender; competitor adds one CUBIC flow (its own
// connection) beside it in the same direction, and returns its goodput as the second value.
func runOne(t *testing.T, r row, c cell, competitor bool) (result, float64) {
	up := newBottleneck(labRate, labOWD, c.queue)
	down := newBottleneck(labRate, labOWD, c.queue)
	if c.upload {
		up.loss, down.aggr = c.loss, c.aggr
	} else {
		down.loss, up.aggr = c.loss, c.aggr
	}
	p := newPath(up, down)
	defer p.close()
	stls, ctls := tlsConfigs(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = udp.SetReadBuffer(8 << 20)
	_ = udp.SetWriteBuffer(8 << 20)
	ln, err := quic.Listen(udp, stls, quicConf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	front := p.forward(t, udp.LocalAddr().(*net.UDPAddr))
	ctx, cancel := context.WithTimeout(context.Background(), labWarm+labWin+20*time.Second)
	defer cancel()

	var received atomic.Int64 // the bulk receiver's bytes, from the window's start
	var counting atomic.Bool
	var compRecv atomic.Int64
	serverDone := make(chan struct{})
	flows := 1
	if competitor {
		flows = 2
	}
	go func() {
		defer close(serverDone)
		for i := range flows {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			go serve(ctx, t, conn, i == 0 && !r.cubic, r, c, &received, &counting, &compRecv, i)
		}
		<-ctx.Done()
	}()
	dial := func() *quic.Conn {
		cu, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		_ = cu.SetReadBuffer(8 << 20)
		_ = cu.SetWriteBuffer(8 << 20)
		tr := &quic.Transport{Conn: cu}
		conn, err := tr.Dial(ctx, front, ctls, quicConf)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	conn := dial()
	defer conn.CloseWithError(0, "")
	if c.upload {
		install(t, conn, r.make())
	}
	// Stream 0: bulk; stream 4: probes.
	bulk, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bulk.Write([]byte{'B'}); err != nil {
		t.Fatal(err)
	}
	if c.upload {
		go sendBulk(ctx, bulk)
	} else {
		go countBulk(bulk, &received, &counting)
	}
	if competitor {
		cc := dial()
		defer cc.CloseWithError(0, "")
		if c.upload {
			install(t, cc, newCubic())
		}
		s, err := cc.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Write([]byte{'C'}); err != nil {
			t.Fatal(err)
		}
		if c.upload {
			go sendBulk(ctx, s)
		} else {
			go countBulk(s, &compRecv, &counting)
		}
	}
	probe, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Write([]byte{'P'}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(labWarm)
	received.Store(0)
	compRecv.Store(0)
	counting.Store(true)
	sample := p.sample()
	start := time.Now()
	var rtts []float64
	buf := make([]byte, 1)
	for time.Since(start) < labWin {
		t0 := time.Now()
		if _, err := probe.Write([]byte{1}); err != nil {
			break
		}
		if _, err := io.ReadFull(probe, buf); err != nil {
			break
		}
		rtts = append(rtts, float64(time.Since(t0))/float64(time.Millisecond))
		if d := probeGap - time.Since(t0); d > 0 {
			time.Sleep(d)
		}
	}
	el := time.Since(start).Seconds()
	counting.Store(false)
	qu, qd := sample()
	q := qd
	if c.upload {
		q = qu
	}
	res := result{rpm: 60000 / medianOf(rtts), mbps: float64(received.Load()) * 8 / el / 1e6, queueMs: q, lost: up.lost + down.lost}
	return res, float64(compRecv.Load()) * 8 / el / 1e6
}

func serve(ctx context.Context, t *testing.T, conn *quic.Conn, solomon bool, r row, c cell,
	received *atomic.Int64, counting *atomic.Bool, compRecv *atomic.Int64, idx int) {
	if !c.upload {
		var ctrl congestion.Controller
		if idx == 0 {
			ctrl = r.make()
		} else {
			ctrl = newCubic()
		}
		install(t, conn, ctrl)
	}
	_ = solomon
	for {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func() {
			kind := make([]byte, 1)
			if _, err := io.ReadFull(s, kind); err != nil {
				return
			}
			switch kind[0] {
			case 'P':
				buf := make([]byte, 1)
				for {
					if _, err := io.ReadFull(s, buf); err != nil {
						return
					}
					if _, err := s.Write(buf); err != nil {
						return
					}
				}
			case 'B', 'C':
				if c.upload {
					dst := received
					if kind[0] == 'C' {
						dst = compRecv
					}
					countBulk(s, dst, counting)
				} else {
					sendBulk(ctx, s)
				}
			}
		}()
	}
}

func sendBulk(ctx context.Context, s *quic.Stream) {
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
		if _, err := s.Write(buf); err != nil {
			return
		}
	}
}

func countBulk(s *quic.Stream, n *atomic.Int64, counting *atomic.Bool) {
	buf := make([]byte, 64<<10)
	for {
		k, err := s.Read(buf)
		if counting.Load() {
			n.Add(int64(k))
		}
		if err != nil {
			return
		}
	}
}

func meanSpread(v []float64) string {
	s := slices.Clone(v)
	slices.Sort(s)
	sum := 0.0
	for _, x := range s {
		sum += x
	}
	return fmt.Sprintf("%6.1f [%6.1f–%6.1f]", sum/float64(len(s)), s[0], s[len(s)-1])
}

// TestCCLab runs every cell for every row, interleaved run by run, and logs the means and ranges.
func TestCCLab(t *testing.T) {
	rs, cs, n := pick("CCLAB_ROWS", rows, func(r row) string { return r.name }), pick("CCLAB_CELLS", cells, func(c cell) string { return c.name }), runs()
	for _, c := range cs {
		got := map[string][][4]float64{}
		for i := 0; i < n; i++ {
			for _, r := range rs {
				res, _ := runOne(t, r, c, false)
				got[r.name] = append(got[r.name], [4]float64{res.rpm, res.mbps, res.queueMs, float64(res.lost)})
				t.Logf("%-14s %-12s run %d: RPM %5.0f  goodput %5.2f Mbit/s  queue %6.1f ms  lost %d", c.name, r.name, i+1, res.rpm, res.mbps, res.queueMs, res.lost)
			}
		}
		for _, r := range rs {
			var rpm, mb, q []float64
			for _, x := range got[r.name] {
				rpm, mb, q = append(rpm, x[0]), append(mb, x[1]), append(q, x[2])
			}
			t.Logf("SUMMARY %-14s %-12s n=%d  RPM %s  Mbit/s %s  queue ms %s", c.name, r.name, n, meanSpread(rpm), meanSpread(mb), meanSpread(q))
		}
	}
}

// TestCCLabFairness: one Solomon flow and one CUBIC flow (its own connection) share the bottleneck in the same
// direction; logs each one's goodput.
func TestCCLabFairness(t *testing.T) {
	rs, n := pick("CCLAB_ROWS", rows, func(r row) string { return r.name }), runs()
	for _, c := range []cell{{name: "fair-clean-up", queue: labBDP, upload: true}, {name: "fair-bloat-up", queue: labRate / 8, upload: true}} {
		for _, r := range rs {
			var a, b []float64
			for i := 0; i < n; i++ {
				res, comp := runOne(t, r, c, true)
				a, b = append(a, res.mbps), append(b, comp)
				t.Logf("%-14s %-12s run %d: Solomon %5.2f  CUBIC %5.2f Mbit/s  RPM %4.0f", c.name, r.name, i+1, res.mbps, comp, res.rpm)
			}
			t.Logf("SUMMARY %-14s %-12s n=%d  Solomon %s  CUBIC %s", c.name, r.name, n, meanSpread(a), meanSpread(b))
		}
	}
}
