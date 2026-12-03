//go:build fieldlab && advlab

package fieldlab

import (
	"math"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
)

func TestSummarize(t *testing.T) {
	s := Summarize([]float64{10, 12, 14, 16, 18, 20, 22, 24, 26, 28})
	if s.N != 10 || s.Mean != 19 || math.Abs(s.SD-6.0553) > 1e-3 {
		t.Fatalf("%+v", s)
	}
	half := 2.262 * s.SD / math.Sqrt(10)
	if math.Abs(s.Lo-(19-half)) > 1e-9 || math.Abs(s.Hi-(19+half)) > 1e-9 {
		t.Fatalf("interval %v-%v", s.Lo, s.Hi)
	}
}

func TestVerdict(t *testing.T) {
	row := func(v ...float64) Row { return Row{Summary: Summarize(v)} }
	hi := row(20, 20.1, 19.9, 20, 20.2, 19.8, 20, 20.1, 19.9, 20)
	lo := row(10, 10.1, 9.9, 10, 10.2, 9.8, 10, 10.1, 9.9, 10)
	wide := row(5, 25, 5, 25, 5, 25, 5, 25, 5, 25)
	if Verdict(hi, lo, true) != "lead" || Verdict(lo, hi, true) != "loss" || Verdict(hi, wide, true) != "tie" {
		t.Fatal("verdicts")
	}
	if Verdict(lo, hi, false) != "lead" {
		t.Fatal("lower is better")
	}
	few := row(30, 30, 30)
	if Verdict(few, lo, true) != "n/a" || Lead(few, lo, true) {
		t.Fatal("a lead with fewer than MinRuns runs")
	}
	if Verdict(hi, Row{NotRun: "x"}, true) != "n/a" {
		t.Fatal("not-run row")
	}
}

func TestMarkdownLabels(t *testing.T) {
	sc := Scorecard{Label: Label, Commit: "abc", Machine: ThisMachine(), Cells: []Cell{{Name: "c", Metric: "m", Unit: "u",
		HigherIsBetter: true, Path: "p", Rows: []Row{{Protocol: "Solomon", Summary: Summarize([]float64{1, 2})}, {Protocol: "X", NotRun: "why"}}}}}
	md := sc.Markdown()
	for _, want := range []string{Label, "`abc`", "CPUs", "not run: why"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown lacks %q:\n%s", want, md)
		}
	}
}

func TestArtifacts(t *testing.T) {
	all, err := Artifacts()
	if err != nil || len(all) == 0 {
		t.Fatalf("%v %v", all, err)
	}
	if a, ok := Lookup("hysteria"); !ok || a.Version == "" || len(a.SHA256) != 64 {
		t.Fatalf("hysteria pin %+v", a)
	}
}

// TestUDPProxy: the proxy relays both ways and imposes its path's delay and
// loss.
func TestUDPProxy(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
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
	path := Path{Up: emulate.Config{Delay: 20 * time.Millisecond}, Down: emulate.Config{Delay: 20 * time.Millisecond, Loss: 0.5}}
	p, err := NewUDPProxy(echo.LocalAddr().(*net.UDPAddr).AddrPort(), path, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(p.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := 0
	for i := range 40 {
		start := time.Now()
		_, _ = c.Write([]byte{byte(i)})
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 16)
		if _, err := c.Read(buf); err == nil {
			got++
			if rtt := time.Since(start); rtt < 40*time.Millisecond {
				t.Fatalf("round trip %v under the path's 40 ms", rtt)
			}
		}
	}
	if got < 8 || got > 32 {
		t.Fatalf("%d of 40 echoes with 50 %% loss one way", got)
	}
	up, down := p.Stats()
	if up.Sent != 40 || down.Loss == 0 {
		t.Fatalf("stats up %+v down %+v", up, down)
	}
	_ = netip.Addr{}
}
