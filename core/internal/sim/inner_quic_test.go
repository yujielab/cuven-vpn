//go:build sim

package sim

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Solomon loss bug 2 (efficiency handoff: "Solomon collapses to ~0.34 Mbit/s in some 10 %-loss h3 runs", 2 of 27 in
// the matrix): an inner QUIC download (quic-go, its default controller) through the real stack on the lab's
// 20 Mbit/s, 80 ms path with random loss, many seeds, so a collapse shows as an outlier. Arms: plain, fec (隧道丢包修复,
// NEG fec), std (标准's push on a lossy network: fec, dup, losstol up, bb1 down). Run: SIM_LOSS=0.10 SIM_N=20 go test -tags sim -run TestInnerQUICLoss ./internal/sim -v

func innerQUICCell(t *testing.T, arm string, loss float64, secs int, seed uint64) (mbit float64, note string) {
	relay := func(*cuventransport.RelayConfig) {}
	var config func(*wg.Config)
	if arm == "std" {
		// 标准 as shipped on a lossy network 自动 has not seen: loss repair, flow-start duplication, the lossy
		// uploader (losstol) and the BBRv1 downlink it asks for (bb1).
		config = func(c *wg.Config) { c.LossRepair, c.FlowDuplication, c.TunnelCC = true, true, wg.TunnelCCLossTol }
		relay = func(c *cuventransport.RelayConfig) {
			c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegFEC).With(cuventransport.NegDup).With(cuventransport.NegBB1)
		}
	}
	if arm == "fec" {
		wg.EnableLossRepair(true)
		defer wg.EnableLossRepair(false)
		relay = func(c *cuventransport.RelayConfig) {
			c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegFEC)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		imp := Impairment{RateBps: 20e6, Delay: 40 * time.Millisecond, Loss: loss, Overhead: 28, MaxPayload: applySimPacketSize(t)}
		path := NewPath(imp, imp, seed)
		defer func() {
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
		}()
		stack, err := StartStackWith(path, StackOptions{Relay: relay, Config: config})
		if err != nil {
			note = "start: " + err.Error()
			return
		}
		defer synctest.Wait()
		defer stack.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client, server := stack.Conns(ctx)
		serverTLS, clientTLS, _ := SelfSigned()
		serverTLS.NextProtos, clientTLS.NextProtos = []string{"bulk"}, []string{"bulk"}
		ln, err := (&quic.Transport{Conn: server}).Listen(serverTLS, innerQUICConfig())
		if err != nil {
			note = "listen: " + err.Error()
			return
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			s, err := c.OpenStream()
			if err != nil {
				return
			}
			buf := make([]byte, 32<<10)
			for ctx.Err() == nil {
				if _, err := s.Write(buf); err != nil {
					return
				}
			}
		}()
		dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
		conn, err := (&quic.Transport{Conn: client}).Dial(dctx, server.LocalAddr(), clientTLS, innerQUICConfig())
		dcancel()
		if err != nil {
			note = "dial: " + err.Error()
			return
		}
		defer conn.CloseWithError(0, "")
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			note = "accept: " + err.Error()
			return
		}
		start := time.Now()
		var n int64
		buf := make([]byte, 64<<10)
		for time.Since(start) < time.Duration(secs)*time.Second {
			_ = s.SetReadDeadline(start.Add(time.Duration(secs) * time.Second))
			k, err := s.Read(buf)
			n += int64(k)
			if err != nil && err != io.EOF {
				break
			}
		}
		mbit = float64(n*8) / float64(secs) / 1e6
		st := conn.ConnectionStats()
		f := stack.Client.FEC()
		note = fmt.Sprintf("inner srtt=%v granted=%v fec(level=%d recovered=%d retx=%d loss=%.3f)", st.SmoothedRTT.Round(time.Millisecond),
			stack.Client.RelayGranted(), f.Level, f.Recovered, f.Retransmits, f.PathLoss)
		cancel()
	})
	return mbit, note
}

func TestInnerQUICLoss(t *testing.T) {
	if os.Getenv("SIM_LOSS") == "" {
		t.Skip("set SIM_LOSS")
	}
	n, secs := envInt("SIM_N", 10), envInt("SIM_SECS", 20)
	for _, ls := range envList("SIM_LOSS", "0.10") {
		loss, _ := strconv.ParseFloat(ls, 64)
		for _, arm := range envList("SIM_ARMS", "plain,fec") {
			var vals []float64
			for i := range n {
				v, note := innerQUICCell(t, arm, loss, secs, uint64(3000+envInt("SIM_SEED0", 0)+i))
				vals = append(vals, v)
				t.Logf("run loss=%.2f arm=%s seed=%d: %.2f Mbit/s %s", loss, arm, 3000+i, v, note)
			}
			m, sd := meanSD(vals)
			fmt.Printf("QCELL loss=%.2f arm=%-6s n=%d mean=%.2f sd=%.2f min=%.2f\n", loss, arm, n, m, sd, minOf(vals))
		}
	}
}

// innerQUICConfig fits the tunnel's 1280-byte inner MTU: 1200-byte packets, no path MTU discovery.
func innerQUICConfig() *quic.Config {
	return &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true}
}
