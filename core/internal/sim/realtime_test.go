//go:build sim

package sim

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The real-time UDP cell (fieldlab speed.RealtimeCells) in process: a constant-rate flow of 250 packets of 1000 B per
// second (2 Mbit/s), echoed by the server, on the lab's bursty path (20 Mbit/s, 80 ms, Gilbert-Elliott both ways:
// good to bad 0.01, bad to good 0.25, half the bad state's packets lost). Reported, as the lab does: the share of
// packets with no echo within 1 s, and the echoes' round trip p95 − min.
//
// Arms: plain (no loss repair), std (标准's push: LOSSY-1 loss repair and LOSSY-E flow-start duplication).
//
// Run: SIM_N=5 SIM_ARMS=plain,std go test -tags sim -run TestRealtimeGE ./internal/sim -v

// simDownlinkSwitch is cuven-wg-relay's DownlinkSwitch for bb1 (the binary sets it in main; without it every
// downlink grant is withdrawn in process).
func simDownlinkSwitch(conn *quic.Conn, controller cuventransport.NegBit) error {
	if controller != cuventransport.NegBB1 {
		return fmt.Errorf("no downlink controller for NEG position %d in the sim", controller)
	}
	return conn.SetCongestionControl(solcc.BBRv1())
}

func realtimeArm(arm string) (opts StackOptions, reset func()) {
	prev := cuventransport.DownlinkSwitch
	cuventransport.DownlinkSwitch = simDownlinkSwitch
	reset = func() { cuventransport.DownlinkSwitch = prev }
	switch arm {
	case "plain":
	case "bbr": // the loss-tolerant controllers alone, no repair
		opts.Config = func(c *wg.Config) { c.TunnelCC = wg.TunnelCCBBR1 }
		opts.Relay = func(c *cuventransport.RelayConfig) {
			c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegBB1)
		}
	case "std":
		// 标准's push: 自动 on a network it has not seen starts on the lossy uploader (BBRv1 up, bb1 down).
		opts.Config = func(c *wg.Config) {
			c.LossRepair, c.FlowDuplication, c.TunnelCC = true, true, wg.TunnelCCBBR1
		}
		opts.Relay = func(c *cuventransport.RelayConfig) {
			c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegFEC).With(cuventransport.NegDup).With(cuventransport.NegBB1)
		}
	}
	return opts, reset
}

func runRealtimeCell(t *testing.T, arm string, secs int, seed uint64) (lossPct, jitterMs float64) {
	opts, reset := realtimeArm(arm)
	defer reset()
	synctest.Test(t, func(t *testing.T) {
		imp := Impairment{RateBps: 20e6, Delay: time.Duration(envInt("SIM_OWD_MS", 40)) * time.Millisecond, Overhead: 28,
			MaxPayload: applySimPacketSize(t), Loss: envFloat("SIM_RT_LOSS", 0),
			GEGoodToBad: envFloat("SIM_GE_GB", 0.01), GEBadToGood: envFloat("SIM_GE_BG", 0.25), GELossBad: envFloat("SIM_GE_LOSS", 0.5)}
		clean := imp
		clean.GEGoodToBad, clean.Loss = 0, 0
		path := NewPath(clean, clean, seed)
		stack, err := StartStackWith(path, opts)
		if err != nil {
			t.Errorf("start: %v", err)
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		client, server := stack.Conns(ctx)
		// The echo.
		var echoed atomic.Int64
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, err := server.ReadFrom(buf)
				if err != nil {
					return
				}
				echoed.Add(1)
				_, _ = server.WriteTo(buf[:n], addr)
			}
		}()
		const rate, size = 250, 1000
		total := (5 + secs) * rate
		sent := make([]time.Time, total)
		rtt := make([]time.Duration, total)
		go func() {
			buf := make([]byte, 2048)
			for {
				n, _, err := client.ReadFrom(buf)
				if err != nil {
					return
				}
				if n < 4 {
					continue
				}
				i := int(binary.BigEndian.Uint32(buf))
				if i < total && rtt[i] == 0 {
					rtt[i] = time.Since(sent[i])
				}
			}
		}()
		// A warm-up second on the clean path (handshake, carrier), then the bursty path for 5 + secs seconds; the
		// first 5 s are not measured (the lab's warm-up).
		time.Sleep(2 * time.Second)
		path.Set(imp, imp)
		start := time.Now()
		pkt := make([]byte, size)
		for i := range total {
			time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / rate)))
			binary.BigEndian.PutUint32(pkt, uint32(i))
			sent[i] = time.Now()
			_, _ = client.WriteTo(pkt, nil)
		}
		time.Sleep(time.Second + 100*time.Millisecond)
		var got []time.Duration
		lost := 0
		for i := 5 * rate; i < total; i++ {
			if rtt[i] == 0 || rtt[i] > time.Second {
				lost++
				continue
			}
			got = append(got, rtt[i])
		}
		if os.Getenv("SIM_RT_DEBUG") != "" {
			for sec := 0; sec < total/rate; sec++ {
				miss := 0
				for i := sec * rate; i < (sec+1)*rate; i++ {
					if rtt[i] == 0 {
						miss++
					}
				}
				fmt.Printf("DEBUG sec %d miss %d\n", sec, miss)
			}
			fmt.Printf("DEBUG echoed %d of %d\n", echoed.Load(), total)
			up, down := path.Stats()
			fmt.Printf("DEBUG up %+v\nDEBUG down %+v\n", up, down)
		}
		cancel()
		stack.Close()
		_ = path.Endpoint(0).Close()
		_ = path.Endpoint(1).Close()
		synctest.Wait()
		slices.Sort(got)
		if len(got) > 0 && os.Getenv("SIM_RT_DEBUG") != "" {
			q := func(f float64) time.Duration { return got[int(f*float64(len(got)-1))] }
			fmt.Printf("DEBUG rtt min %v p50 %v p80 %v p90 %v p95 %v p99 %v\n", got[0], q(.5), q(.8), q(.9), q(.95), q(.99))
		}
		if len(got) > 0 {
			jitterMs = float64(got[int(0.95*float64(len(got)-1))]-got[0]) / 1e6
		}
		lossPct = 100 * float64(lost) / float64(total-5*rate)
	})
	return lossPct, jitterMs
}

func envFloat(key string, def float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(key), 64); err == nil {
		return v
	}
	return def
}

func TestRealtimeGE(t *testing.T) {
	if os.Getenv("SIM_ARMS") == "" {
		t.Skip("set SIM_ARMS")
	}
	n, secs := envInt("SIM_N", 3), envInt("SIM_SECS", 20)
	for _, arm := range envList("SIM_ARMS", "plain,std") {
		var losses, jitters []float64
		for i := range n {
			l, j := runRealtimeCell(t, arm, secs, uint64(2000+envInt("SIM_SEED0", 0)+i))
			losses, jitters = append(losses, l), append(jitters, j)
			t.Logf("run arm=%s seed=%d: loss %.2f %%, jitter %.1f ms", arm, 2000+i, l, j)
		}
		lm, llo, lhi := tInterval(losses)
		jm, jlo, jhi := tInterval(jitters)
		fmt.Printf("RT arm=%-8s n=%d loss=%.2f%% CI[%.2f, %.2f] jitter=%.1fms CI[%.1f, %.1f]\n", arm, n, lm, llo, lhi, jm, jlo, jhi)
	}
}
