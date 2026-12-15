//go:build sim

package sim

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// P6's head-of-line cost (docs/research/solomon-security-review.md, M2): with cover on the reliable path, a lost cover
// packet holds the data behind it on the request stream (rc, lossy capsules) or in ordered release (ord) for about
// one round trip, as a lost data packet always did. The measure: a small paced flow (172-byte UDP payloads, a voice
// call's size, every 20 ms, both ways at once) inside the tunnel, cover at level 1 both ways (as shipped), on the
// lab's bridge shape (20 Mbit/s, 80 ms RTT) with random loss both ways. Each run reports the p50 and p95 one-way delay
// of each direction and the share of packets that never arrived. Arms: rc, lossy (CUVEN_R18_LOSSY_CAPSULE at 1 %),
// fec (LOSSY-1, as shipped 标准), ord; the suffix +p6off sends cover by the former rule (always a plain DATAGRAM).
//
//	go test -tags sim -run '^TestCoverHOL$' ./internal/sim -v
//	with SIM_LOSS=0.01,0.03,0.10 SIM_ARMS=rc,rc+p6off,lossy,lossy+p6off,fec,fec+p6off,ord,ord+p6off SIM_N=10 SIM_SECS=20
func TestCoverHOL(t *testing.T) {
	if os.Getenv("SIM_LOSS") == "" && testing.Short() {
		t.Skip("set SIM_LOSS")
	}
	n, secs := envInt("SIM_N", 3), envInt("SIM_SECS", 20)
	for _, ls := range envList("SIM_LOSS", "0.03") {
		loss, err := strconv.ParseFloat(ls, 64)
		if err != nil {
			t.Fatal(err)
		}
		for _, arm := range envList("SIM_ARMS", "rc,rc+p6off") {
			var r [2][3][]float64 // direction (up, down) × (p50, p95, lost %)
			for i := range n {
				got := runCoverHOL(t, arm, loss, secs, uint64(2000+i))
				for d := range 2 {
					for k := range 3 {
						r[d][k] = append(r[d][k], got[d][k])
					}
				}
				t.Logf("run loss=%.2f arm=%s seed=%d: up p50 %.1f p95 %.1f ms lost %.2f%%, down p50 %.1f p95 %.1f ms lost %.2f%%",
					loss, arm, 2000+i, got[0][0], got[0][1], got[0][2], got[1][0], got[1][1], got[1][2])
			}
			for d, dir := range []string{"up", "down"} {
				p50, h50 := meanCI(r[d][0])
				p95, h95 := meanCI(r[d][1])
				lost, hl := meanCI(r[d][2])
				fmt.Printf("HOL loss=%.2f dir=%-4s arm=%-12s n=%d p50=%.1f±%.1f p95=%.1f±%.1f ms lost=%.2f±%.2f%%\n",
					loss, dir, arm, n, p50, h50, p95, h95, lost, hl)
			}
		}
	}
}

// meanCI returns the mean and the half-width of its 95 % confidence interval (normal approximation).
func meanCI(v []float64) (float64, float64) {
	m, sd := meanSD(v)
	return m, 1.96 * sd / math.Sqrt(float64(len(v)))
}

// holArm sets an arm's process-wide switches and returns the relay's offer change and a reset.
func holArm(arm string) (func(*cuventransport.RelayConfig), func()) {
	base := arm
	p6off := false
	if b, ok := cutSuffix(arm, "+p6off"); ok {
		base, p6off = b, true
	}
	cuventransport.SetCoverFollowsData(!p6off)
	relay := func(*cuventransport.RelayConfig) {}
	switch base {
	case "rc", "ord":
		relay = func(c *cuventransport.RelayConfig) {
			c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegRC).With(cuventransport.NegOrd).With(cuventransport.NegFEC)
		}
		if base == "rc" {
			wg.SetReliableCarriage(true)
		} else {
			wg.SetOrderedRepair(true)
		}
	case "fec":
		relay = func(c *cuventransport.RelayConfig) {
			c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegFEC)
		}
		wg.EnableLossRepair(true)
	case "lossy":
		cuventransport.SetLossyCapsule(0.01) // both ends: one process
	}
	return relay, func() {
		cuventransport.SetCoverFollowsData(true)
		wg.SetReliableCarriage(false)
		wg.EnableLossRepair(false)
		cuventransport.SetLossyCapsule(0)
	}
}

func cutSuffix(s, suffix string) (string, bool) {
	if len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)], true
	}
	return s, false
}

// runCoverHOL runs one arm once and returns, per direction (up, down), the p50 and p95 one-way delay in ms and the
// share of the flow lost in per cent.
func runCoverHOL(t *testing.T, arm string, loss float64, secs int, seed uint64) (out [2][3]float64) {
	relayOpt, reset := holArm(arm)
	defer reset()
	synctest.Test(t, func(t *testing.T) {
		imp := Impairment{RateBps: 20e6, Delay: 40 * time.Millisecond, Loss: loss, Overhead: 28}
		path := NewPath(imp, imp, seed)
		o := StackOptions{Relay: relayOpt}
		o.HTTPS3.MaxCoverLevel = 1
		o.Config = func(cfg *wg.Config) { cfg.Obfuscation = cover.Balanced }
		stack, err := StartStackWith(path, o)
		if err != nil {
			t.Errorf("start: %v", err)
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
			return
		}
		// Warm-up: the WireGuard handshake first.
		wctx, wcancel := context.WithCancel(context.Background())
		wc, ws := stack.Conns(wctx)
		_ = TCPTransfer(ws, wc, TCPOptions{Bytes: 32 << 10, MSS: 1200, CC: Cubic, Deadline: 30 * time.Second})
		wcancel()
		synctest.Wait()

		ctx, cancel := context.WithCancel(context.Background())
		client, server := stack.Conns(ctx)
		const every, size = 20 * time.Millisecond, 172
		count := int(time.Duration(secs) * time.Second / every)
		var mu sync.Mutex
		delays := [2][]float64{}
		var wgr sync.WaitGroup
		for d, conn := range []net.PacketConn{server, client} { // up: the server reads; down: the client reads
			wgr.Go(func() {
				buf := make([]byte, 2048)
				for {
					n, _, err := conn.ReadFrom(buf)
					if err != nil {
						return
					}
					if n != size {
						continue
					}
					sent := int64(binary.BigEndian.Uint64(buf[8:]))
					mu.Lock()
					delays[d] = append(delays[d], float64(time.Now().UnixNano()-sent)/1e6)
					mu.Unlock()
				}
			})
		}
		tick := time.NewTicker(every)
		for i := range count {
			for _, w := range []net.PacketConn{client, server} {
				p := make([]byte, size)
				binary.BigEndian.PutUint64(p, uint64(i))
				binary.BigEndian.PutUint64(p[8:], uint64(time.Now().UnixNano()))
				_, _ = w.WriteTo(p, nil)
			}
			<-tick.C
		}
		tick.Stop()
		time.Sleep(3 * time.Second) // the last packets' recovery
		cancel()
		stack.Close()
		_ = path.Endpoint(0).Close()
		_ = path.Endpoint(1).Close()
		synctest.Wait()
		wgr.Wait()
		for d := range 2 {
			v := slices.Clone(delays[d])
			slices.Sort(v)
			if len(v) == 0 {
				out[d] = [3]float64{math.NaN(), math.NaN(), 100}
				continue
			}
			out[d] = [3]float64{v[len(v)/2], v[len(v)*95/100], 100 * float64(count-len(v)) / float64(count)}
		}
	})
	return out
}
