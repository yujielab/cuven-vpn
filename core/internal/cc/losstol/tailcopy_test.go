package losstol

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// tailRounds is bookFeed.rounds with copied pairs (R21 tail repair, quic-go patch 40): of a round's 100 packets,
// 2×pairs are an original and its copy; every packet is lost with probability p on its own. The pairs are reported
// as the fork's ack handler reports them (its TestCuvenTailPair holds that):
//
//   - one of the two lost, the other acknowledged first: a NoCongestion loss;
//   - one lost first, the other acknowledged afterwards: a loss, then OnSpuriousLoss for it;
//   - both lost: two losses.
func (f *bookFeed) tailRounds(n, pairs int, p float64) {
	for range n {
		var first, second congestion.AckEvent
		var spurious []int64
		send := func(i int) int64 {
			f.c.OnPacketSent(congestion.SentPacket{Time: f.now, PacketNumber: f.pn, Bytes: 1200, PriorInFlight: i * 1200, AckEliciting: true})
			f.pn++
			return f.pn - 1
		}
		for i := range 100 - 2*pairs {
			pn, ev := send(i), &first
			if i >= 50 {
				ev = &second
			}
			if f.rng.Float64() < p {
				ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: pn, Bytes: 1200})
			} else {
				ev.Acked = append(ev.Acked, congestion.AckedPacket{PacketNumber: pn, Bytes: 1200})
			}
		}
		for k := range pairs {
			a, b := send(100-2*pairs+2*k), send(100-2*pairs+2*k+1)
			la, lb := f.rng.Float64() < p, f.rng.Float64() < p
			switch {
			case la && lb:
				second.Lost = append(second.Lost, congestion.LostPacket{PacketNumber: a, Bytes: 1200}, congestion.LostPacket{PacketNumber: b, Bytes: 1200})
			case !la && !lb:
				second.Acked = append(second.Acked, congestion.AckedPacket{PacketNumber: a, Bytes: 1200}, congestion.AckedPacket{PacketNumber: b, Bytes: 1200})
			default:
				lost, got := a, b
				if lb {
					lost, got = b, a
				}
				if k%2 == 0 { // the other one was acknowledged first
					first.Acked = append(first.Acked, congestion.AckedPacket{PacketNumber: got, Bytes: 1200})
					second.Lost = append(second.Lost, congestion.LostPacket{PacketNumber: lost, Bytes: 1200, NoCongestion: true})
				} else { // lost first, repaired by the other one afterwards
					first.Lost = append(first.Lost, congestion.LostPacket{PacketNumber: lost, Bytes: 1200})
					second.Acked = append(second.Acked, congestion.AckedPacket{PacketNumber: got, Bytes: 1200})
					spurious = append(spurious, lost)
				}
			}
		}
		f.now = f.now.Add(40 * time.Millisecond)
		first.Time, first.PriorInFlight = f.now, 100*1200
		f.c.OnRTTUpdated()
		f.c.OnAckEvent(first)
		f.now = f.now.Add(40 * time.Millisecond)
		second.Time, second.PriorInFlight = f.now, 50*1200
		f.c.OnRTTUpdated()
		f.c.OnAckEvent(second)
		for _, pn := range spurious {
			f.c.OnSpuriousLoss(pn)
		}
	}
}

// meanFloor runs step n times and returns the floor's mean over the last three quarters of the steps: the floor
// is learned round by round and set back by the sender's own loss probes, so one reading says little.
func meanFloor(c bookSender, n int, step func()) float64 {
	var sum float64
	var k int
	for i := range n {
		step()
		if i >= n/4 {
			sum += c.rawFloor()
			k++
		}
	}
	return sum / float64(k)
}

// TestTailCopiesDoNotInflateFloor (R21 loss-4): with tail copies on, the floor a loss-tolerant sender learns is
// what it learns of the same injected loss without them, not more. A copied pair one of whose packets is lost is
// no loss event (the other delivered the bytes), so the floor reads the loss of what was sent once plus the pairs
// lost twice: at most the path's loss, and under it by no more than the share of packets that are in pairs. A
// clean path with copies stays at 0.
func TestTailCopiesDoNotInflateFloor(t *testing.T) {
	const p, pairs = 0.05, 3 // 6 % of the packets are an original or its copy
	for name, make_ := range bookSenders() {
		plain, copies := newBookFeed(make_()), newBookFeed(make_())
		b := meanFloor(plain.c, 400, func() { plain.rounds(1, p, 0, false) })
		a := meanFloor(copies.c, 400, func() { copies.tailRounds(1, pairs, p) })
		t.Logf("%s: mean floor %.4f with copies, %.4f without, at %.0f %% injected loss", name, a, b, 100*p)
		if b < 0.5*p || b > 1.2*p {
			t.Errorf("%s: floor %.4f without copies at %.2f injected loss: the feed does not teach the floor", name, b, p)
		}
		if a > b+0.1*p {
			t.Errorf("%s: floor %.4f with copies, %.4f without: inflated", name, a, b)
		}
		if a < b-0.2*p {
			t.Errorf("%s: floor %.4f with copies, %.4f without: the copies hide the path's loss", name, a, b)
		}
		clean := newBookFeed(make_())
		clean.tailRounds(120, pairs, 0)
		if f := clean.c.rawFloor(); f != 0 {
			t.Errorf("%s: floor %.5f on a clean path with copies", name, f)
		}
	}
}

// TestTailCopiesWithoutLossBook: with the loss book off (Config.NoLossBook) tail copies still leave the floor
// sane. A pair's loss the other packet had already delivered is a NoCongestion loss, which the loss model skips
// with or without the book; a loss the copy repaired afterwards is reported spurious, which only the book
// refunds, so without it that loss stands. The floor is then finite, at most a little over the one without copies
// (never over the injected loss by more than the pairs' share), and 0 on a clean path.
func TestTailCopiesWithoutLossBook(t *testing.T) {
	const p, pairs = 0.05, 3
	for name, make_ := range map[string]func() bookSender{
		"BBR1": func() bookSender {
			return &BBR1{cfg: Config{NoLossBook: true}.withDefaults(), inner: stubCC{}, book: lossBook{off: true}}
		},
		"Controller": func() bookSender { return New(Config{NoLossBook: true}) },
	} {
		plain, copies := newBookFeed(make_()), newBookFeed(make_())
		b := meanFloor(plain.c, 400, func() { plain.rounds(1, p, 0, false) })
		a := meanFloor(copies.c, 400, func() { copies.tailRounds(1, pairs, p) })
		t.Logf("%s, no loss book: mean floor %.4f with copies, %.4f without, at %.0f %% injected loss", name, a, b, 100*p)
		if !(a >= 0.5*p && a <= b+0.1*p) {
			t.Errorf("%s: floor %.4f with copies and no loss book, %.4f without copies", name, a, b)
		}
		clean := newBookFeed(make_())
		clean.tailRounds(120, pairs, 0)
		if f := clean.c.rawFloor(); f != 0 {
			t.Errorf("%s: floor %.5f on a clean path with copies", name, f)
		}
	}
}
