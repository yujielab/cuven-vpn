//go:build advlab

package wg

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// TestSpeculativeOpeningTell is the opening-classifier tell check of the speculative first flight, in-process (a
// measurement: CUVEN_SPEC_TELL=1 runs it, CUVEN_SPEC_TELL_N openings per arm, default 40). An on-path observer sees
// a cold connect's first 350 ms at the test forwarder (100 ms round trip; UDP payload sizes and times). Three arms
// against the same relay: Solomon with the switch off, Solomon with it on, and a plain HTTP/3 page fetch (quic-go's
// client: GET / and a second GET, the persona's decoy answering). The advlab battery (classify.Best, logistic and
// stumps, 5 folds, bootstrap interval) scores each pair with the Opening features alone and with every feature set.
//
// The question: does the switch add a tell? If on vs off separates, that alone is not one (an observer must tell
// Cuven from other traffic, not from Cuven); the tell is "on vs plain H3" scoring above "off vs plain H3".
func TestSpeculativeOpeningTell(t *testing.T) {
	if os.Getenv("CUVEN_SPEC_TELL") == "" {
		t.Skip("CUVEN_SPEC_TELL=1 runs the opening-classifier tell check")
	}
	n := 40
	if v := os.Getenv("CUVEN_SPEC_TELL_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	const window = 350 * time.Millisecond
	saved := tcpTermSpeculative.Load()
	t.Cleanup(func() { SetSpeculativeFirstFlight(saved) })

	type arm int
	const (
		armOff arm = iota
		armOn
		armH3
	)
	capture := func(a arm, i int) *trace.Trace {
		env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
		SetSpeculativeFirstFlight(a == armOn)
		echo := specEchoServer(t)
		tr := &trace.Trace{Meta: trace.Meta{Name: fmt.Sprintf("spec-tell/%d/%04d", a, i), Label: fmt.Sprint(a),
			Source: trace.SourceSynthetic}}
		var mu sync.Mutex
		var first time.Time
		observe := func(up bool, size int) {
			mu.Lock()
			defer mu.Unlock()
			now := time.Now()
			if first.IsZero() {
				first = now
			}
			at := now.Sub(first)
			if at > window {
				return
			}
			dir := trace.Down
			if up {
				dir = trace.Up
			}
			tr.Records = append(tr.Records, trace.Record{T: at, Dir: dir, Size: size, Class: trace.ClassQUICShort})
		}
		env.quic.observe.Store(&observe)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		switch a {
		case armH3:
			rt := &http3.Transport{
				TLSClientConfig: &tls.Config{ServerName: testServerName, RootCAs: env.roots, NextProtos: []string{http3.NextProtoH3}},
				QUICConfig:      &quic.Config{},
			}
			defer rt.Close()
			client := &http.Client{Transport: rt}
			for _, path := range []string{"/", "/favicon.ico"} {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+env.endpoint.String()+path, nil)
				if resp, err := client.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				} else {
					t.Fatalf("plain H3: %v", err)
				}
			}
		default:
			tunnel, err := Open(ctx, env.cfg, 1280)
			if err != nil {
				t.Fatal(err)
			}
			defer tunnel.Close()
			device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
			conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write(make([]byte, 517)); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 517)); err != nil {
				t.Fatal(err)
			}
		}
		mu.Lock()
		start := first
		mu.Unlock()
		time.Sleep(time.Until(start.Add(window + 50*time.Millisecond)))
		env.quic.observe.Store(nil)
		mu.Lock()
		defer mu.Unlock()
		return tr
	}
	traces := map[arm][]*trace.Trace{}
	for i := range n {
		for _, a := range []arm{armOff, armOn, armH3} {
			traces[a] = append(traces[a], capture(a, i))
		}
	}
	all := classify.Concat(classify.CUMUL, classify.Bursts, classify.Flow, classify.Opening)
	names := map[arm]string{armOff: "Solomon off", armOn: "Solomon spec", armH3: "plain H3"}
	for _, pair := range [][2]arm{{armOn, armOff}, {armOff, armH3}, {armOn, armH3}} {
		for _, fs := range []struct {
			name string
			f    classify.Features
		}{{"opening", classify.Opening}, {"all", all}} {
			model, r, err := classify.Best(classify.Samples(fs.f, traces[pair[0]], traces[pair[1]]), 5, 200, 1)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%-12s vs %-12s %-7s features: AUC %.3f [%.3f, %.3f] (%s, n=%d+%d)", names[pair[0]], names[pair[1]],
				fs.name, r.AUC, r.Lo, r.Hi, model, len(traces[pair[0]]), len(traces[pair[1]]))
		}
	}
}
