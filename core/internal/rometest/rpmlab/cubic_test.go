package rpmlab

import (
	"math"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// cubic is CUBIC (RFC 9438) as a quic-go controller, for the lab's competing flow only: slow start, one reduction
// to β = 0.7 per round of losses, the cubic growth W(t) = C (t - K)^3 + W_max with C = 0.4, the Reno-friendly
// estimate, and fast convergence. Paced at 1.25 W / srtt (2 W / srtt in slow start), as Linux paces with fq.
type cubic struct {
	rtt        congestion.RTT
	mss        int
	cwnd       float64 // bytes
	ssthresh   float64
	wMax       float64 // bytes, at the last reduction
	wLastMax   float64
	k          float64 // seconds
	epoch      time.Time
	wEst       float64
	largest    int64 // largest packet number sent
	recovery   int64 // losses of packets up to this one belong to the last reduction
	reductions int
}

const (
	cubicC    = 0.4
	cubicBeta = 0.7
)

func newCubic() *cubic { return &cubic{ssthresh: math.Inf(1), recovery: -1} }

func (c *cubic) Start(s congestion.State) {
	c.rtt, c.mss = s.RTT, s.MaxDatagramSize
	if c.cwnd == 0 {
		c.cwnd = float64(10 * c.mss)
	}
}

func (c *cubic) OnPacketSent(p congestion.SentPacket) { c.largest = max(c.largest, p.PacketNumber) }
func (c *cubic) OnRTTUpdated()                        {}
func (c *cubic) OnPacketAcked(int64, int)             {}
func (c *cubic) OnSpuriousLoss(int64)                 {}
func (c *cubic) OnPTO(time.Time)                      {}
func (c *cubic) SetMaxDatagramSize(n int)             { c.mss = n }
func (c *cubic) Window() int                          { return int(c.cwnd) }
func (c *cubic) CanSend(inFlight int) bool            { return float64(inFlight) < c.cwnd }

func (c *cubic) OnCongestionEvent(pn int64, _ bool) {
	if pn <= c.recovery {
		return
	}
	c.recovery = c.largest
	c.reductions++
	if c.cwnd < c.wLastMax {
		c.wMax = c.cwnd * (1 + cubicBeta) / 2 // fast convergence
	} else {
		c.wMax = c.cwnd
	}
	c.wLastMax = c.cwnd
	c.cwnd = max(c.cwnd*cubicBeta, float64(2*c.mss))
	c.ssthresh = c.cwnd
	c.epoch = time.Time{}
}

func (c *cubic) OnAckEvent(e congestion.AckEvent) {
	acked := 0
	for _, a := range e.Acked {
		if a.PacketNumber > c.recovery {
			acked += a.Bytes
		}
	}
	if acked == 0 {
		return
	}
	if c.cwnd < c.ssthresh {
		c.cwnd += float64(acked)
		return
	}
	mss := float64(c.mss)
	if c.epoch.IsZero() {
		c.epoch = e.Time
		c.wEst = c.cwnd
		c.k = 0
		if c.wMax > c.cwnd {
			c.k = math.Cbrt((c.wMax - c.cwnd) / mss / cubicC)
		}
	}
	rtt := c.rtt.SmoothedRTT()
	t := e.Time.Sub(c.epoch).Seconds() + rtt.Seconds()
	target := cubicC*math.Pow(t-c.k, 3)*mss + c.wMax
	if c.wMax == 0 {
		target = c.cwnd + mss
	}
	target = min(target, 1.5*c.cwnd)
	alpha := 3 * (1 - cubicBeta) / (1 + cubicBeta)
	c.wEst += alpha * float64(acked) / c.cwnd * mss
	if target > c.cwnd {
		c.cwnd += (target - c.cwnd) / c.cwnd * float64(acked)
	} else {
		c.cwnd += 0.01 * float64(acked) / c.cwnd * mss
	}
	c.cwnd = max(c.cwnd, c.wEst)
}

func (c *cubic) PacingRate() float64 {
	srtt := c.rtt.SmoothedRTT()
	if srtt <= 0 {
		srtt = 100 * time.Millisecond
	}
	gain := 1.25
	if c.cwnd < c.ssthresh {
		gain = 2
	}
	return gain * c.cwnd / srtt.Seconds()
}

type fixedRTT time.Duration

func (r fixedRTT) SmoothedRTT() time.Duration { return time.Duration(r) }
func (r fixedRTT) MinRTT() time.Duration      { return time.Duration(r) }
func (r fixedRTT) LatestRTT() time.Duration   { return time.Duration(r) }

// CUBIC's shape: slow start doubles, a loss cuts to β, the window comes back to W_max after K seconds and grows
// past it, and losses of the same round cut once.
func TestCubic(t *testing.T) {
	const mss = 1000
	c := newCubic()
	c.Start(congestion.State{RTT: fixedRTT(80 * time.Millisecond), MaxDatagramSize: mss})
	now := time.Unix(0, 0)
	pn := int64(0)
	ack := func(bytes int) {
		var acked []congestion.AckedPacket
		for bytes > 0 {
			pn++
			c.OnPacketSent(congestion.SentPacket{PacketNumber: pn, Bytes: mss})
			acked = append(acked, congestion.AckedPacket{PacketNumber: pn, Bytes: mss})
			bytes -= mss
		}
		c.OnAckEvent(congestion.AckEvent{Time: now, Acked: acked})
	}
	ack(10 * mss)
	if c.Window() != 20*mss {
		t.Fatalf("slow start: %d", c.Window())
	}
	ack(80 * mss) // 100 segments
	c.OnCongestionEvent(pn, false)
	c.OnCongestionEvent(pn-1, false) // the same round
	if c.Window() != 70*mss || c.reductions != 1 {
		t.Fatalf("after a loss: %d, %d reductions", c.Window(), c.reductions)
	}
	k := math.Cbrt(30 / cubicC) // seconds back to W_max
	for s := 0.0; s < k-0.2; s += 0.08 {
		now = time.Unix(0, 0).Add(time.Duration(s * float64(time.Second)))
		ack(c.Window())
	}
	if w := c.Window(); w < 85*mss || w > 100*mss {
		t.Fatalf("just before K: %d segments, want a plateau below W_max = 100", w/mss)
	}
	for s := k; s < k+3; s += 0.08 {
		now = time.Unix(0, 0).Add(time.Duration(s * float64(time.Second)))
		ack(c.Window())
	}
	if w := c.Window(); w < 105*mss {
		t.Fatalf("3 s past K: %d segments, want growth past W_max", w/mss)
	}
	if r := c.PacingRate(); r < 1.2*float64(c.Window())/0.08 || r > 1.3*float64(c.Window())/0.08 {
		t.Fatalf("pacing %f", r)
	}
}
