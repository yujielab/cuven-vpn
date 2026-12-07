package losstol

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// stubCC is a fixed-rate inner controller: 1 MB/s, window 100 KB.
type stubCC struct{}

func (stubCC) Start(congestion.State)             {}
func (stubCC) OnPacketSent(congestion.SentPacket) {}
func (stubCC) OnRTTUpdated()                      {}
func (stubCC) OnCongestionEvent(int64, bool)      {}
func (stubCC) OnPacketAcked(int64, int)           {}
func (stubCC) OnAckEvent(congestion.AckEvent)     {}
func (stubCC) OnSpuriousLoss(int64)               {}
func (stubCC) OnPTO(time.Time)                    {}
func (stubCC) SetMaxDatagramSize(int)             {}
func (stubCC) Window() int                        { return 100_000 }
func (stubCC) CanSend(n int) bool                 { return n < 100_000 }
func (stubCC) PacingRate() float64                { return 1e6 }

// feed runs BBR1 over rounds of 100 packets at a constant 80 ms RTT (no queue), each lost with probability p.
func feed(b *BBR1, rtt *simRTT, now *time.Time, rounds int, p float64, rng *rand.Rand) {
	var pn int64
	for range rounds {
		*now = now.Add(80 * time.Millisecond)
		ev := congestion.AckEvent{Time: *now}
		for range 100 {
			b.OnPacketSent(congestion.SentPacket{Time: *now, PacketNumber: pn, Bytes: 1200, AckEliciting: true})
			if rng.Float64() < p {
				ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: pn, Bytes: 1200})
			} else {
				ev.Acked = append(ev.Acked, congestion.AckedPacket{PacketNumber: pn, Bytes: 1200})
			}
			pn++
		}
		rtt.latest = 80 * time.Millisecond
		b.OnRTTUpdated()
		b.OnAckEvent(ev)
	}
}

func TestBBR1Compensates(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for _, p := range []float64{0, 0.05} {
		b := &BBR1{cfg: Config{}.withDefaults(), inner: stubCC{}}
		rtt := &simRTT{latest: 80 * time.Millisecond, min: 80 * time.Millisecond, smoothed: 80 * time.Millisecond}
		now := time.Unix(1000, 0)
		b.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: 1200})
		feed(b, rtt, &now, 200, p, rng)
		f := b.AmbientLoss()
		t.Logf("loss %.0f%%: floor %.3f, pacing %.0f, window %d", p*100, f, b.PacingRate(), b.Window())
		if p == 0 && (f != 0 || b.PacingRate() != 1e6) {
			t.Errorf("clean: floor %.3f, pacing %.0f", f, b.PacingRate())
		}
		if p > 0 && (f < 0.03 || f > 0.08 || (!b.probing && b.PacingRate() <= 1e6)) {
			t.Errorf("5 %% loss: floor %.3f, pacing %.0f", f, b.PacingRate())
		}
	}
}
