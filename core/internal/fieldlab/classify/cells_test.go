//go:build advlab

package classify

import (
	"math/rand/v2"
	"net"
	"net/netip"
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
