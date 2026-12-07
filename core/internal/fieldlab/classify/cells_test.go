//go:build advlab

package classify

import (
	"crypto/tls"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// synthetic makes n traces whose down records have a size around down.
func synthetic(label string, n, down int, rng *rand.Rand) []*trace.Trace {
	var out []*trace.Trace
	for range n {
		var recs []trace.Record
		for k := range 40 {
			dir, size := trace.Up, 100+rng.IntN(50)
			if k%2 == 1 {
				dir, size = trace.Down, down+rng.IntN(200)
			}
			recs = append(recs, trace.Record{T: time.Duration(k) * 5 * time.Millisecond, Dir: dir, Size: size,
				Class: trace.ClassUDP})
		}
		out = append(out, &trace.Trace{Meta: trace.Meta{Label: label}, Records: recs})
	}
	return out
}

// TestCellSeparatesAndControls: one distribution against itself reads near one half; two distinct ones near one; the
// row carries the label, the counts and an interval holding its AUC.
func TestCellSeparatesAndControls(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	a, b, c := synthetic("a", 30, 1000, rng), synthetic("b", 30, 1000, rng), synthetic("c", 30, 1150, rng)
	same, err := Cell(a, b, "cumul", "m", "n")
	if err != nil {
		t.Fatal(err)
	}
	if same.Separability > 0.75 {
		t.Errorf("same distribution: AUC %.3f", same.AUC)
	}
	apart, err := Cell(a, c, "cumul", "m", "n")
	if err != nil {
		t.Fatal(err)
	}
	if apart.AUC < 0.9 {
		t.Errorf("distinct distributions: AUC %.3f", apart.AUC)
	}
	for _, r := range []Row{same, apart} {
		if r.Label != Label || r.NPositive != 30 || r.NNegative != 30 || len(r.Models) != Repeats ||
			r.Lo > r.MinAUC || r.Hi < r.MaxAUC || r.MinAUC > r.AUC || r.MaxAUC < r.AUC ||
			r.SepLo > r.Separability || r.SepHi < r.Separability || r.Separability < 0.5 {
			t.Errorf("row %+v", r)
		}
	}
	if strings.Contains(same.Notes, "degenerate") {
		t.Errorf("non-separable row noted degenerate: %q", same.Notes)
	}
	// Perfectly separable traces: every repeat ranks all n/n pairs, and the row says its interval is degenerate.
	far := synthetic("far", 30, 5000, rng)
	perfect, err := Cell(a, far, "cumul", "m", "n")
	if err != nil {
		t.Fatal(err)
	}
	if perfect.MinAUC != 1 || !strings.Contains(perfect.Notes, "degenerate") || !strings.HasPrefix(perfect.Notes, "n; ") {
		t.Errorf("perfectly separable row: min AUC %v, notes %q", perfect.MinAUC, perfect.Notes)
	}
	if _, err := Cell(a[:5], c, "cumul", "", ""); err == nil {
		t.Error("too few traces accepted")
	}
	if _, err := Cell(a, c, "nope", "", ""); err == nil {
		t.Error("unknown feature set accepted")
	}
	rows, err := Cells(a, c, "", "")
	if err != nil || len(rows) != len(FeatureSets) {
		t.Fatalf("Cells: %d rows, %v", len(rows), err)
	}
}

// TestRelayOrderAndReset: datagrams pass in order with the delay, both directions are recorded, and after Reset the
// old client is no longer relayed and the recording starts empty.
func TestRelayOrderAndReset(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	const delay = 10 * time.Millisecond
	r, err := NewRelay(echo.LocalAddr().String(), delay)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	exchange := func(c *net.UDPConn, count int) {
		t.Helper()
		start := time.Now()
		for i := range count {
			if _, err := c.Write([]byte{byte(i), 0, 0, 0}[:1+i%4]); err != nil {
				t.Fatal(err)
			}
		}
		buf := make([]byte, 16)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		for i := range count {
			n, err := c.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			if buf[0] != byte(i) || n != 1+i%4 {
				t.Fatalf("datagram %d came back as %d (%d bytes): reordered", i, buf[0], n)
			}
		}
		if rtt := time.Since(start); rtt < 2*delay {
			t.Errorf("round trip %v, under twice the delay", rtt)
		}
	}
	first, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netipAddrPort(r.Addr())))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	exchange(first, 50)
	if got := len(r.Trace(trace.Meta{}).Records); got != 100 {
		t.Fatalf("%d records, want 100", got)
	}
	if err := r.Reset(); err != nil {
		t.Fatal(err)
	}
	_, _ = first.Write([]byte{9}) // a straggler of the earlier recording
	second, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netipAddrPort(r.Addr())))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	exchange(second, 10)
	if got := len(r.Trace(trace.Meta{}).Records); got != 20 {
		t.Fatalf("%d records after Reset, want 20", got)
	}
}

func netipAddrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// separability flips an AUC below one half and its interval; at or above one half it keeps them.
func TestSeparability(t *testing.T) {
	for _, c := range []struct{ auc, lo, hi, sep, sepLo, sepHi float64 }{
		{0.30, 0.20, 0.45, 0.70, 0.55, 0.80},
		{0.50, 0.40, 0.60, 0.50, 0.40, 0.60},
		{0.90, 0.85, 0.95, 0.90, 0.85, 0.95},
	} {
		sep, lo, hi := separability(c.auc, c.lo, c.hi)
		if math.Abs(sep-c.sep) > 1e-9 || math.Abs(lo-c.sepLo) > 1e-9 || math.Abs(hi-c.sepHi) > 1e-9 {
			t.Errorf("separability(%v, %v, %v) = %v, %v, %v", c.auc, c.lo, c.hi, sep, lo, hi)
		}
	}
}

// The TCP relay records the client's TLS records as Up and the server's as Down: the first record is the client's
// ClientHello, the second the server's first flight.
func TestTCPRelayDirections(t *testing.T) {
	cert, err := testCert()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		_, _ = c.Write(buf[:n])
	}()
	r, err := NewTCPRelay(ln.Addr().String(), 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := tls.Dial("tcp", r.Addr(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	time.Sleep(20 * time.Millisecond)
	recs := r.Trace(trace.Meta{}).Records
	if len(recs) < 2 || recs[0].Dir != trace.Up || recs[1].Dir != trace.Down {
		t.Fatalf("records %+v: want the ClientHello Up, then the server's flight Down", recs)
	}
}

// With a path MTU the relay drops a datagram whose IPv4 packet would exceed it, in either direction, counts it and
// does not record it; a datagram that fits passes.
func TestRelayPathMTU(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
			_, _ = echo.WriteToUDP(make([]byte, 1400), from) // too big for the path on the way down
		}
	}()
	r, err := NewRelay(echo.LocalAddr().String(), time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.SetPathMTU(1400)
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netipAddrPort(r.Addr())))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(make([]byte, 1373)) // 1401-byte packet: dropped on the way up
	_, _ = c.Write(make([]byte, 1372)) // 1400: fits
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c.Read(buf)
	if err != nil || n != 1372 {
		t.Fatalf("read %d, %v: want the 1372-byte echo", n, err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := r.Oversize(); got != 2 {
		t.Errorf("%d oversize, want 2 (one each way)", got)
	}
	for _, rec := range r.Trace(trace.Meta{}).Records {
		if rec.Size > 1372 {
			t.Errorf("recorded a %d-byte datagram that did not cross the path", rec.Size)
		}
	}
}

// StripTiming keeps sizes, directions and order, zeroes every time and marks the label; the original is unchanged.
func TestStripTiming(t *testing.T) {
	in := synthetic("x", 1, 1000, rand.New(rand.NewPCG(3, 4)))
	out := StripTiming(in)
	if out[0].Meta.Label != "sizes:x" || len(out[0].Records) != len(in[0].Records) {
		t.Fatalf("label %q, %d records", out[0].Meta.Label, len(out[0].Records))
	}
	for k, r := range out[0].Records {
		o := in[0].Records[k]
		if r.T != 0 || r.Size != o.Size || r.Dir != o.Dir {
			t.Fatalf("record %d: %+v from %+v", k, r, o)
		}
	}
	if in[0].Records[1].T == 0 || in[0].Meta.Label != "x" {
		t.Fatal("the original changed")
	}
}
