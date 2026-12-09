//go:build sim

package sim

import (
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
)

// The paired Hysteria 2 arm of the loss cells. Hysteria 2 terminates the app's TCP on the device and carries its
// bytes on one QUIC stream to the server, which opens the origin connection; the app's TCP never crosses the lossy
// path. Its goodput on the path is therefore the goodput of one QUIC stream, under Hysteria 2's controller: BBRv1
// (its default without bandwidth settings; the fork's congestion.BBRv1, as Hysteria 2's own port of quic-go's
// BBR) or Brutal at the link's rate (brutal below, a transcription of Hysteria 2's core/internal/congestion/brutal).
// Same path, same seeds, same QUIC packet size (SIM_PKT) and the same warm-up as the Solomon arms, so the arms can
// be paired run by run.
//
// Run: SIM_PKT=1452 SIM_LOSS=0.01,0.03,0.10 SIM_N=10 SIM_ARMS=hy2bbr,hy2brutal,rc go test -tags sim -run TestLossPaired ./internal/sim -v

// brutal is Hysteria 2's Brutal: it sends at bps / ackRate with a window of 2 × bps × srtt / ackRate, where ackRate
// is the acknowledged fraction of the packets the last 5 seconds decided (at least 0.8, 1 under 50 samples).
type brutal struct {
	bps      float64 // bytes per second
	rtt      congestion.RTT
	datagram int
	slots    [5]struct {
		sec         int64
		acked, lost int
	}
	ackRate float64
}

func newBrutal(bitsPerSecond float64) *brutal { return &brutal{bps: bitsPerSecond / 8, ackRate: 1} }

func (b *brutal) Start(s congestion.State) { b.rtt, b.datagram = s.RTT, s.MaxDatagramSize }
func (b *brutal) OnPacketSent(congestion.SentPacket)  {}
func (b *brutal) OnRTTUpdated()                       {}
func (b *brutal) OnSpuriousLoss(int64)                {}
func (b *brutal) OnPTO(time.Time)                     {}
func (b *brutal) SetMaxDatagramSize(n int)            { b.datagram = n }
func (b *brutal) OnCongestionEvent(int64, bool)       {}
func (b *brutal) OnPacketAcked(int64, int)            {}
func (b *brutal) PacingRate() float64                 { return b.bps / b.ackRate }
func (b *brutal) CanSend(inFlight int) bool           { return inFlight < b.Window() }
func (b *brutal) Window() int {
	rtt := b.rtt.SmoothedRTT()
	if rtt <= 0 {
		return 10240
	}
	return max(b.datagram, int(b.bps*rtt.Seconds()*2/b.ackRate))
}

func (b *brutal) OnAckEvent(e congestion.AckEvent) {
	sec := e.Time.Unix()
	slot := &b.slots[sec%int64(len(b.slots))]
	if slot.sec != sec {
		slot.sec, slot.acked, slot.lost = sec, 0, 0
	}
	slot.acked += len(e.Acked)
	for _, l := range e.Lost {
		if !l.NoCongestion {
			slot.lost++
		}
	}
	var acked, lost int
	for _, s := range b.slots {
		if sec-s.sec < int64(len(b.slots)) {
			acked, lost = acked+s.acked, lost+s.lost
		}
	}
	if acked+lost < 50 {
		b.ackRate = 1
		return
	}
	b.ackRate = max(0.8, float64(acked)/float64(acked+lost))
}

var _ congestion.Controller = (*brutal)(nil)

// runHY2Cell is one Hysteria 2 run: a warm-up of 32 KiB on its own stream, then one stream's bulk transfer in dir
// for secs. It returns the stream's goodput and the path's delivered bytes (IP and UDP headers included) per goodput
// byte in the transfer's direction.
func runHY2Cell(t *testing.T, arm, dir string, loss float64, secs int, seed uint64) (mbit, wire float64) {
	synctest.Test(t, func(t *testing.T) {
		imp := Impairment{RateBps: 20e6, Delay: time.Duration(envInt("SIM_OWD_MS", 40)) * time.Millisecond, Loss: loss, Overhead: 28,
			MaxPayload: applySimPacketSize(t)}
		path := NewPath(imp, imp, seed)
		defer func() {
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
			synctest.Wait()
		}()
		serverTLS, clientTLS, err := SelfSigned()
		if err != nil {
			t.Fatal(err)
		}
		pkt := uint16(envInt("SIM_PKT", 1200))
		cfg := func() *quic.Config {
			if os.Getenv("SIM_HY2_PLAIN") != "" {
				return &quic.Config{MaxIdleTimeout: time.Hour, InitialPacketSize: pkt, }
			}
			return &quic.Config{MaxIdleTimeout: time.Hour, InitialPacketSize: pkt, DisablePathMTUDiscovery: true,
				// Hysteria 2's defaults: 8 MiB stream and 20 MiB connection receive windows.
				InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20,
				InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20}
		}
		ln, err := quic.Listen(path.Endpoint(1), serverTLS, cfg())
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		accepted := make(chan *quic.Conn, 1)
		go func() {
			conn, err := ln.Accept(context.Background())
			if err == nil {
				accepted <- conn
			}
			close(accepted)
		}()
		client, err := quic.Dial(context.Background(), path.Endpoint(0), path.Endpoint(0).RemoteAddr(), clientTLS, cfg())
		if err != nil {
			t.Errorf("dial: %v", err)
			return
		}
		server := <-accepted
		if server == nil {
			t.Error("no connection accepted")
			return
		}
		defer client.CloseWithError(0, "")
		defer server.CloseWithError(0, "")
		sender, receiver := client, server
		if dir == "down" {
			sender, receiver = server, client
		}
		transfer := func(n int64, d time.Duration) (int64, time.Duration) {
			ctx, cancel := context.WithTimeout(context.Background(), d)
			defer cancel()
			got := make(chan int64, 1)
			go func() {
				s, err := receiver.AcceptStream(ctx)
				if err != nil {
					got <- 0
					return
				}
				_ = s.SetReadDeadline(time.Now().Add(d))
				var total int64
				buf := make([]byte, 64<<10)
				for total < n {
					k, err := s.Read(buf)
					total += int64(k)
					if err != nil {
						break
					}
				}
				s.CancelRead(0)
				got <- total
			}()
			start := time.Now()
			s, err := sender.OpenStreamSync(ctx)
			if err != nil {
				return 0, 0
			}
			go func() {
				buf := make([]byte, 64<<10)
				for sent := int64(0); sent < n; {
					k, err := s.Write(buf[:min(int64(len(buf)), n-sent)])
					sent += int64(k)
					if err != nil {
						return
					}
				}
				_ = s.Close()
			}()
			total := <-got
			el := time.Since(start)
			s.CancelWrite(0)
			cancel()
			if el > d {
				el = d
			}
			return total, el
		}
		_, _ = transfer(32<<10, 30*time.Second)
		// The controller goes in once the handshake is confirmed (patch 19), as the relay installs bb1.
		for _, c := range []*quic.Conn{client, server} {
			var ctrl congestion.Controller
			switch arm {
			case "hy2brutal":
				ctrl = newBrutal(20e6)
			case "hy2bbr":
				ctrl = congestion.BBRv1()
			default:
				continue
			}
			if err := c.SetInitialCongestionControl(ctrl); err != nil {
				t.Errorf("%s: %v", arm, err)
				return
			}
		}
		up0, down0 := path.Stats()
		bytes, el := transfer(1<<40, time.Duration(secs)*time.Second)
		up1, down1 := path.Stats()
		mbit = float64(bytes*8) / el.Seconds() / 1e6
		delivered := down1.BytesDelivered - down0.BytesDelivered
		if dir == "up" {
			delivered = up1.BytesDelivered - up0.BytesDelivered
		}
		if bytes > 0 {
			wire = float64(delivered) / float64(bytes)
		}
	})
	return mbit, wire
}

// TestLossPaired runs the Solomon arms (lossArm: plain, rc, ...) and the Hysteria 2 arms (hy2bbr, hy2brutal) on
// the same seeds and prints each arm's mean with a 95 % interval and, for every Solomon arm, its paired difference
// to each Hysteria 2 arm (mean and 95 % t interval over the seeds).
func TestLossPaired(t *testing.T) {
	if os.Getenv("SIM_LOSS") == "" {
		t.Skip("set SIM_LOSS")
	}
	n, secs := envInt("SIM_N", 5), envInt("SIM_SECS", 20)
	for _, ls := range envList("SIM_LOSS", "0.03") {
		loss, err := strconv.ParseFloat(ls, 64)
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range envList("SIM_DIRS", "up,down") {
			arms := envList("SIM_ARMS", "hy2bbr,hy2brutal,rc")
			vals := map[string][]float64{}
			wires := map[string][]float64{}
			for i := range n {
				seed := uint64(1000 + envInt("SIM_SEED0", 0) + i)
				for _, arm := range arms {
					var v, w float64
					if strings.HasPrefix(arm, "hy2") {
						v, w = runHY2Cell(t, arm, dir, loss, secs, seed)
					} else {
						v, w = runLossCellWire(t, arm, dir, loss, secs, seed)
					}
					vals[arm], wires[arm] = append(vals[arm], v), append(wires[arm], w)
					t.Logf("run loss=%.2f dir=%s arm=%s seed=%d: %.2f Mbit/s, wire %.3f", loss, dir, arm, seed, v, w)
				}
			}
			for _, arm := range arms {
				m, lo, hi := tInterval(vals[arm])
				wm, _ := meanSD(wires[arm])
				fmt.Printf("ARM loss=%.2f dir=%-4s arm=%-10s n=%d mean=%.2f CI[%.2f, %.2f] wire=%.3f\n", loss, dir, arm, n, m, lo, hi, wm)
			}
			for _, a := range arms {
				if a == "hy2bbr" || a == "hy2brutal" {
					continue
				}
				for _, h := range []string{"hy2bbr", "hy2brutal"} {
					if vals[h] == nil {
						continue
					}
					d := make([]float64, n)
					for i := range d {
						d[i] = vals[a][i] - vals[h][i]
					}
					m, lo, hi := tInterval(d)
					hm, _ := meanSD(vals[h])
					fmt.Printf("PAIR loss=%.2f dir=%-4s %s-%s n=%d diff=%+.2f CI[%+.2f, %+.2f] (%+.1f%%)\n", loss, dir, a, h, n, m, lo, hi, 100*m/hm)
				}
			}
		}
	}
}

// tInterval is the mean and its 95 % Student-t interval.
func tInterval(v []float64) (mean, lo, hi float64) {
	m, sd := meanSD(v)
	if len(v) < 2 {
		return m, m, m
	}
	q := tQuantile975(len(v) - 1)
	h := q * sd / math.Sqrt(float64(len(v)))
	return m, m - h, m + h
}

func tQuantile975(df int) float64 {
	table := map[int]float64{1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
		10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 19: 2.093, 24: 2.064, 29: 2.045}
	keys := make([]int, 0, len(table))
	for k := range table {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		if df <= k {
			return table[k]
		}
	}
	return 1.96
}

var _ = io.EOF
