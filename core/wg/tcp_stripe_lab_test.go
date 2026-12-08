//go:build advlab

package wg

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/capture"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// TestTCPStripeObserver (R18 robustness, sub-track tcp-stripe; CUVEN_STRIPE_OBSERVER=1 runs it) measures what a
// passive observer between the client and the relay sees of a striped TCP carrier session, with the Adversary
// Lab's own classifiers (我们自己的分类器，不代表审查系统). A recording proxy on loopback keeps the TLS records of
// every connection of one session (directions, sizes, times, which connection), for the same workload in each arm:
//
//   - plain-a, plain-b: the TCP carrier as shipped (two arms, captured alternately: the null);
//   - fixed-4, fixed-6: a striped session that opens its further connections at once;
//   - adaptive: a striped session with the adaptive rule on a path without loss (one connection).
//
// It reports the connections per session, the bytes on the wire, and how well the battery tells each arm from
// plain-a: on the session's merged records (an observer that groups by address pair) with and without timing.
// CUVEN_STRIPE_OBSERVER_N is the captures per arm (default 40); CUVEN_STRIPE_OBSERVER_OUT receives the rows as JSON.
func TestTCPStripeObserver(t *testing.T) {
	if os.Getenv("CUVEN_STRIPE_OBSERVER") == "" {
		t.Skip("CUVEN_STRIPE_OBSERVER=1 runs the capture (about 10 minutes)")
	}
	n := 40
	fmt.Sscan(os.Getenv("CUVEN_STRIPE_OBSERVER_N"), &n)
	type arm struct {
		name     string
		stripes  int
		adaptive bool
	}
	arms := []arm{{"plain-a", 0, false}, {"plain-b", 0, false}, {"fixed-4", 4, false}, {"fixed-6", 6, false}, {"adaptive", 8, true}}
	t.Cleanup(func() {
		cuventransport.TCPStripeMembers.Store(0)
		SetTCPStripes(0)
		SetTCPStripeAdaptive(false)
	})
	cuventransport.TCPStripeMembers.Store(8)
	relay := stripeStartRelay(t)
	traces := map[string][]*trace.Trace{}
	type armStats struct {
		Connections        []int
		UpBytes, DownBytes []int64
	}
	stats := map[string]*armStats{}
	for round := range n {
		for _, a := range arms { // interleaved, so drift over the run falls on every arm alike
			SetTCPStripes(a.stripes)
			SetTCPStripeAdaptive(a.adaptive)
			tr, connections := stripeObserve(t, relay, fmt.Sprintf("solomon-tcp-%s/%04d", a.name, round), "solomon-tcp-"+a.name)
			traces[a.name] = append(traces[a.name], tr)
			if stats[a.name] == nil {
				stats[a.name] = &armStats{}
			}
			up, down := tr.Bytes()
			s := stats[a.name]
			s.Connections, s.UpBytes, s.DownBytes = append(s.Connections, connections), append(s.UpBytes, up), append(s.DownBytes, down)
		}
	}
	type row struct {
		Label              string
		Positive, Negative string
		Features           string
		Timing             bool
		Model              string
		AUC, Lo, Hi        float64
		N                  int
	}
	var rows []row
	noTiming := func(in []*trace.Trace) []*trace.Trace {
		out := make([]*trace.Trace, len(in))
		for i, tr := range in {
			c := &trace.Trace{Meta: tr.Meta, Records: slices.Clone(tr.Records)}
			for j := range c.Records {
				c.Records[j].T = 0
			}
			out[i] = c
		}
		return out
	}
	features := map[string]classify.Features{
		"all":     classify.Concat(classify.CUMUL, classify.Bursts, classify.Flow, classify.Opening),
		"opening": classify.Opening,
		"flow":    classify.Flow,
	}
	for _, positive := range []string{"plain-b", "fixed-4", "fixed-6", "adaptive"} {
		for _, name := range []string{"all", "flow", "opening"} {
			for _, timing := range []bool{true, false} {
				pos, neg := traces[positive], traces["plain-a"]
				if !timing {
					pos, neg = noTiming(pos), noTiming(neg)
				}
				model, r, err := classify.Best(classify.Samples(features[name], pos, neg), 5, 200, 20261208)
				if err != nil {
					t.Fatal(err)
				}
				rows = append(rows, row{"我们自己的分类器，不代表审查系统", positive, "plain-a", name, timing, model, r.AUC, r.Lo, r.Hi, r.N})
				t.Logf("OBSERVER %-9s vs plain-a  features %-7s timing %-5v  AUC %.3f [%.3f, %.3f] (%s, n=%d)",
					positive, name, timing, r.AUC, r.Lo, r.Hi, model, r.N)
			}
		}
	}
	median := func(v []int64) int64 {
		s := slices.Clone(v)
		slices.Sort(s)
		return s[len(s)/2]
	}
	for _, a := range arms {
		s := stats[a.name]
		t.Logf("OBSERVER %-9s connections per session min %d max %d; median bytes up %d down %d", a.name,
			slices.Min(s.Connections), slices.Max(s.Connections), median(s.UpBytes), median(s.DownBytes))
	}
	if out := os.Getenv("CUVEN_STRIPE_OBSERVER_OUT"); out != "" {
		data, _ := json.MarshalIndent(map[string]any{"captures_per_arm": n, "rows": rows, "arms": stats,
			"workload": "40 requests of 300 B up, 240 messages of 1200 B down with one 80 B message up per four, over 1.2 s; the session open for 2.5 s",
			"vantage":  "TLS records of every connection of the session on loopback (no path delay or loss), merged per session"}, "", "  ")
		if err := os.WriteFile(out, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// stripeObserve opens one carrier session through a recording proxy, carries the workload, closes it, and returns
// the session's trace and how many TLS connections it used.
func stripeObserve(t *testing.T, relay *tcpRelay, name, label string) (*trace.Trace, int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := capture.NewRecorder()
	var mu sync.Mutex
	var conns []net.Conn
	connections := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp4", relay.endpoint.String())
			if err != nil {
				c.Close()
				continue
			}
			mu.Lock()
			flow := uint16(connections)
			connections++
			conns = append(conns, c, b)
			mu.Unlock()
			// Each side is read through a recording wrapper: its reads are what that side sent.
			go func() { _, _ = io.Copy(b, &capture.Conn{Conn: c, Rec: rec, Dir: trace.Down, Flow: flow}); b.Close() }()
			go func() { _, _ = io.Copy(c, &capture.Conn{Conn: b, Rec: rec, Dir: trace.Up, Flow: flow}); c.Close() }()
		}
	}()
	o := relay.options(cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{1}, Negotiates: true})
	o.endpoint = netip.MustParseAddrPort(ln.Addr().String())
	carrier, codec := tcpOpen(t, o)
	started := time.Now()
	var buf [cuventransport.MaxDatagramSize]byte
	send := func(size int) {
		data := make([]byte, size)
		copy(data, []byte{4, 0, 0, 0})
		tcpSend(t, carrier, codec, cuventransport.Data, data)
	}
	// The workload, paced like a short page load inside the tunnel: requests up, then a response down with its
	// acknowledgments going up.
	var peer net.Addr
	for range 40 {
		send(300)
		relay.upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, from, err := relay.upstream.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		peer = from
		time.Sleep(5 * time.Millisecond)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 240 + 60 {
			if _, err := carrier.readPacket(); err != nil {
				return
			}
		}
	}()
	for i := range 240 {
		down := make([]byte, 1200)
		copy(down, []byte{4, 0, 0, 0})
		if _, err := relay.upstream.WriteTo(down, peer); err != nil {
			t.Fatal(err)
		}
		if i%4 == 3 {
			send(80)
			time.Sleep(15 * time.Millisecond)
		}
	}
	time.Sleep(time.Until(started.Add(2500 * time.Millisecond)))
	carrier.Close()
	time.Sleep(100 * time.Millisecond)
	ln.Close()
	mu.Lock()
	for _, c := range conns {
		c.Close()
	}
	count := connections
	mu.Unlock()
	relay.upstream.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	for { // drain what the workload left at the fake WireGuard server
		if _, _, err := relay.upstream.ReadFrom(buf[:]); err != nil {
			break
		}
	}
	<-done
	return rec.Trace(trace.Meta{Name: name, Label: label, Source: trace.SourceInProcess,
		Notes: "tcp carrier session through a loopback recording proxy; synthetic page-load workload"}), count
}
