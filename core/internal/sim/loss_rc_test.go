//go:build sim

package sim

import (
	"context"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Solomon loss (高安全 under loss): the real stack (no TCP-TERM, as 高安全) on the lab's bridge shape, 20 Mbit/s and
// 80 ms RTT, with random loss on both directions, and the TCP model's CUBIC bulk transfer inside the tunnel. Arms:
// plain (shipped 高安全), rc (reliable carriage, NEG 39). The goodput is reported against the (1−p) limit of the
// link's payload rate. Run: go test -tags sim -run TestLossRC ./internal/sim -v
// with SIM_LOSS=0.01,0.03,0.10 SIM_ARMS=plain,rc SIM_DIRS=up,down SIM_N=3 SIM_SECS=20 (SIM_COVER=1: cover as shipped;
// arm suffix +p6off: cover by the former rule, for P6's cost).

func envList(key, def string) []string {
	v := os.Getenv(key)
	if v == "" {
		v = def
	}
	return strings.Split(v, ",")
}

// applySimPacketSize applies SIM_PKT (the carriers' QUIC packet size, e.g. 1452 as the lab's PMTUD finds on a 1500-byte
// path; cuventransport.SetSimInitialPacketSize) and returns the path's MaxPayload for it (0: unlimited).
func applySimPacketSize(t *testing.T) int {
	n := envInt("SIM_PKT", 0)
	if n == 0 {
		return 0
	}
	cuventransport.SetSimInitialPacketSize(uint16(n))
	t.Cleanup(func() { cuventransport.SetSimInitialPacketSize(0) })
	if os.Getenv("SIM_NOMTU") != "" {
		return 0 // no path MTU: the carriers' PMTUD probes pass
	}
	return n + 20
}

func envInt(key string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return n
	}
	return def
}

// lossArm sets the process-wide switches of an arm and returns the relay's offer change and a reset.
func lossArm(arm string) (relay func(*cuventransport.RelayConfig), reset func()) {
	relay = func(*cuventransport.RelayConfig) {}
	reset = func() {
		wg.SetReliableCarriage(false)
		wg.LabReliableNewReno(false)
		cuventransport.SetReliableKeepController(false)
		SetLossArmExtra(arm, false)
	}
	base, _, _ := strings.Cut(arm, "+")
	switch base {
	case "plain":
	case "rc", "ord":
		relay = func(c *cuventransport.RelayConfig) {
			c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegRC).With(cuventransport.NegOrd).With(cuventransport.NegFEC)
		}
		if base == "rc" {
			wg.SetReliableCarriage(true)
		} else {
			wg.SetOrderedRepair(true)
		}
	}
	SetLossArmExtra(arm, true)
	return relay, reset
}

// SetLossArmExtra applies the "+name" suffixes of an arm: +aqmN (the reliable sender's CoDel scale N), +minN
// (the reliable-carriage small-message bound N). Unknown names are ignored.
func SetLossArmExtra(arm string, on bool) {
	_, extras, _ := strings.Cut(arm, "+")
	for _, x := range strings.Split(extras, "+") {
		switch {
		case strings.HasPrefix(x, "aqm"):
			n, _ := strconv.Atoi(x[3:])
			if !on {
				n = 8
			}
			cuventransport.SetReliableAQMScale(n)
		case x == "p6off":
			cuventransport.SetCoverFollowsData(!on) // P6's lab switch: cover as before (always a DATAGRAM)
		case x == "reno": // rc under the connection's own controller (高安全's NewReno)
			wg.LabReliableNewReno(on)
			cuventransport.SetReliableKeepController(on)
		case strings.HasPrefix(x, "min"):
			n, _ := strconv.Atoi(x[3:])
			if !on {
				n = cuventransport.ReliableMinMessage
			}
			cuventransport.SetReliableMin(n)
		}
	}
}

// runLossCellWire is runLossCell's goodput with the path's delivered bytes (IP and UDP headers included) per
// goodput byte in the transfer's direction.
func runLossCellWire(t *testing.T, arm, dir string, loss float64, secs int, seed uint64) (mbit, wire float64) {
	mbit, _, _, wire = runLossCellStats(t, arm, dir, loss, secs, seed)
	return mbit, wire
}

func runLossCell(t *testing.T, arm, dir string, loss float64, secs int, seed uint64) (mbit float64, retx int, warmup time.Duration) {
	mbit, retx, warmup, _ = runLossCellStats(t, arm, dir, loss, secs, seed)
	return mbit, retx, warmup
}

func runLossCellStats(t *testing.T, arm, dir string, loss float64, secs int, seed uint64) (mbit float64, retx int, warmup time.Duration, wire float64) {
	relayOpt, reset := lossArm(arm)
	defer reset()
	synctest.Test(t, func(t *testing.T) {
		imp := Impairment{RateBps: 20e6, Delay: time.Duration(envInt("SIM_OWD_MS", 40)) * time.Millisecond, Loss: loss, Overhead: 28,
			MaxPayload: applySimPacketSize(t)}
		path := NewPath(imp, imp, seed)
		// SIM_COVER=L: cover at level L both ways (the client's 混淆 level, the relay's cover cap), as shipped (1).
		var o StackOptions
		o.Relay = relayOpt
		if c := envInt("SIM_COVER", 0); c > 0 {
			o.HTTPS3.MaxCoverLevel = c
			o.Config = func(cfg *wg.Config) { cfg.Obfuscation = cover.Level(c) }
		}
		stack, err := StartStackWith(path, o)
		if err != nil {
			t.Errorf("start: %v", err)
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
			return
		}
		// Warm-up: the WireGuard handshake and the carrier settle first (a lost handshake costs WireGuard's 5 s
		// retry, which the lab's window also starts after).
		wctx, wcancel := context.WithCancel(context.Background())
		wc, ws := stack.Conns(wctx)
		warm := TCPTransfer(ws, wc, TCPOptions{Bytes: 32 << 10, MSS: 1200, CC: Cubic, Deadline: 30 * time.Second})
		warmup = warm.Duration
		wcancel()
		synctest.Wait() // the warm-up's readers end before the measured transfer's start
		ctx, cancel := context.WithCancel(context.Background())
		client, server := stack.Conns(ctx)
		receiver, sender := server, client // up: the client sends
		if dir == "down" {
			receiver, sender = client, server
		}
		up0, down0 := path.Stats()
		r := TCPTransfer(receiver, sender, TCPOptions{Bytes: 1 << 30, MSS: envInt("SIM_MSS", 1200), CC: Cubic, Deadline: time.Duration(secs) * time.Second, Trace: lossTrace(), NoHyStart: os.Getenv("SIM_NOHYSTART") == "1"})
		up1, down1 := path.Stats()
		delivered := down1.BytesDelivered - down0.BytesDelivered
		if dir == "up" {
			delivered = up1.BytesDelivered - up0.BytesDelivered
		}
		if r.Bytes > 0 {
			wire = float64(delivered) / float64(r.Bytes)
		}
		cancel()
		stack.Close()
		_ = path.Endpoint(0).Close()
		_ = path.Endpoint(1).Close()
		synctest.Wait()
		mbit, retx = r.Goodput()/1e6, r.Retransmits*1000+r.Timeouts
	})
	return mbit, retx, warmup, wire
}

func TestLossRC(t *testing.T) {
	if os.Getenv("SIM_LOSS") == "" && testing.Short() {
		t.Skip("set SIM_LOSS")
	}
	n, secs := envInt("SIM_N", 3), envInt("SIM_SECS", 20)
	if p := os.Getenv("SIM_DEBUG"); p != "" { // one line per virtual second per carrier, both sides
		wg.LabReliableDebug(p)
		cuventransport.SetLabReliableDebug(p)
	}
	for _, ls := range envList("SIM_LOSS", "0.03") {
		loss, err := strconv.ParseFloat(ls, 64)
		if err != nil {
			t.Fatal(err)
		}
		// The limit: the link's IP rate less the tunnel's per-packet overhead, times (1−p). An inner 1240-byte IP
		// packet (MSS 1200 + 40) rides WireGuard (32) in an envelope and a QUIC packet (~60) plus IP/UDP (28).
		limit := 20 * 1200.0 / (1240 + 32 + 60 + 28) * (1 - loss)
		for _, dir := range envList("SIM_DIRS", "up,down") {
			for _, arm := range envList("SIM_ARMS", "plain,rc") {
				var vals []float64
				for i := range n {
					v, retx, warm := runLossCell(t, arm, dir, loss, secs, uint64(1000+i))
					vals = append(vals, v)
					t.Logf("run loss=%.2f dir=%s arm=%s seed=%d: %.2f Mbit/s, %d inner retransmits*1000+timeouts, warm-up %v", loss, dir, arm, 1000+i, v, retx, warm)
				}
				m, sd := meanSD(vals)
				fmt.Printf("CELL loss=%.2f dir=%-4s arm=%-12s n=%d mean=%.2f sd=%.2f min=%.2f limit=%.2f (%.0f%%)\n",
					loss, dir, arm, n, m, sd, minOf(vals), limit, 100*m/limit)
			}
		}
	}
}

// lossTrace logs the inner window twice a virtual second under SIM_TRACE=1.
func lossTrace() func(time.Duration, float64, uint32) {
	if os.Getenv("SIM_TRACE") == "" {
		return nil
	}
	var next time.Duration
	var last float64
	return func(at time.Duration, cwnd float64, delivered uint32) {
		if at >= next || cwnd < last/2 {
			fmt.Printf("TRACE +%.2fs cwnd=%.0f delivered=%d\n", at.Seconds(), cwnd, delivered)
			next = at + 500*time.Millisecond
		}
		last = cwnd
	}
}

func meanSD(v []float64) (float64, float64) {
	var s, q float64
	for _, x := range v {
		s += x
	}
	m := s / float64(len(v))
	for _, x := range v {
		q += (x - m) * (x - m)
	}
	if len(v) < 2 {
		return m, 0
	}
	return m, math.Sqrt(q / float64(len(v)-1))
}

func minOf(v []float64) float64 {
	m := math.Inf(1)
	for _, x := range v {
		m = min(m, x)
	}
	return m
}
