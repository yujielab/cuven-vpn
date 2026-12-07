package bbr3

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
)

// A transport model in quic-go's order: sends, ACKs with reordering, loss detection (packet and time thresholds)
// that reports losses except MTU probes, and QueueProbePacket taking the oldest outstanding silently. Counts every
// ack or reported loss of a packet the adapter tracked but had already evicted.
func TestR4EvictionNeverLosesReported(t *testing.T) {
	for seed := uint64(1); seed <= 200; seed++ {
		r := rand.New(rand.NewPCG(seed, 9))
		q := NewQUIC().(*QUIC)
		rtt := &fakeRTT{latest: 40 * time.Millisecond, smoothed: 40 * time.Millisecond, min: 30 * time.Millisecond}
		now := epoch0
		q.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: 1200})
		type pkt struct {
			pn   int64
			at   time.Time
			size int
			mtu  bool
		}
		var out []pkt
		inflight := 0
		var pn, largest int64 = 0, -1
		lostSignals := 0
		for step := 0; step < 4000; step++ {
			now = now.Add(time.Duration(r.IntN(8)) * time.Millisecond)
			switch k := r.IntN(10); {
			case k < 5: // send
				pn += 1 + int64(r.IntN(2))
				size := 1200
				mtu := r.IntN(40) == 0
				if mtu {
					size = 1400
				}
				q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: size, PriorInFlight: inflight, AckEliciting: true})
				out = append(out, pkt{pn, now, size, mtu})
				inflight += size
			case k < 8: // an ACK frame for a random recent subset (reordering), then loss detection
				if len(out) == 0 {
					continue
				}
				e := congestion.AckEvent{Time: now, PriorInFlight: inflight}
				keep := out[:0]
				for _, p := range out {
					if now.Sub(p.at) > 30*time.Millisecond && r.IntN(3) != 0 {
						e.Acked = append(e.Acked, congestion.AckedPacket{PacketNumber: p.pn, Bytes: p.size})
						largest = max(largest, p.pn)
						inflight -= p.size
						continue
					}
					keep = append(keep, p)
				}
				out = keep
				keep = out[:0]
				for _, p := range out {
					if p.pn < largest-3 || (p.pn < largest && now.Sub(p.at) > 45*time.Millisecond) {
						inflight -= p.size
						if !p.mtu {
							e.Lost = append(e.Lost, congestion.LostPacket{PacketNumber: p.pn, Bytes: p.size})
						}
						continue
					}
					keep = append(keep, p)
				}
				out = keep
				for _, a := range e.Acked {
					if _, ok := q.peek(a.PacketNumber); !ok {
						lostSignals++
					}
				}
				for _, l := range e.Lost {
					if _, ok := q.peek(l.PacketNumber); !ok {
						lostSignals++
					}
				}
				q.OnRTTUpdated()
				q.OnAckEvent(e)
			case k < 9: // PTO with nothing new: QueueProbePacket takes the oldest outstanding silently
				if len(out) > 0 {
					inflight -= out[0].size
					out = out[1:]
					q.OnPTO(now)
				}
			}
		}
		if lostSignals > 0 {
			t.Errorf("seed %d: %d ack/loss reports for evicted packets (ring %d)", seed, lostSignals, len(q.ring))
		}
	}
}

func (q *QUIC) peek(pn int64) (PacketState, bool) {
	i := pn & int64(len(q.ring)-1)
	if q.ring[i].pn != pn {
		return PacketState{}, false
	}
	return q.ring[i].state, true
}

// TestR4EvictionReportedDrops is R4's probe against the patched transport (hs 69527d7, 05b5a75, f0b9e50): the
// PTO-taken packet arrives as a NoCongestion, Abandoned loss and a lost MTU probe as a NoCongestion loss. Nothing is
// ever forgotten, and with every drop reported the ring stays small.
func TestR4EvictionReportedDrops(t *testing.T) {
	for seed := uint64(1); seed <= 200; seed++ {
		r := rand.New(rand.NewPCG(seed, 9))
		q := NewQUIC().(*QUIC)
		rtt := &fakeRTT{latest: 40 * time.Millisecond, smoothed: 40 * time.Millisecond, min: 30 * time.Millisecond}
		now := epoch0
		q.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: 1200})
		type pkt struct {
			pn   int64
			at   time.Time
			size int
			mtu  bool
		}
		var out []pkt
		inflight := 0
		var pn, largest int64 = 0, -1
		lostSignals := 0
		for step := 0; step < 4000; step++ {
			now = now.Add(time.Duration(r.IntN(8)) * time.Millisecond)
			switch k := r.IntN(10); {
			case k < 5: // send
				pn += 1 + int64(r.IntN(2))
				size := 1200
				mtu := r.IntN(40) == 0
				if mtu {
					size = 1400
				}
				q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: size, PriorInFlight: inflight, AckEliciting: true})
				out = append(out, pkt{pn, now, size, mtu})
				inflight += size
			case k < 8: // an ACK frame for a random recent subset (reordering), then loss detection
				if len(out) == 0 {
					continue
				}
				e := congestion.AckEvent{Time: now, PriorInFlight: inflight}
				keep := out[:0]
				for _, p := range out {
					if now.Sub(p.at) > 30*time.Millisecond && r.IntN(3) != 0 {
						e.Acked = append(e.Acked, congestion.AckedPacket{PacketNumber: p.pn, Bytes: p.size})
						largest = max(largest, p.pn)
						inflight -= p.size
						continue
					}
					keep = append(keep, p)
				}
				out = keep
				keep = out[:0]
				for _, p := range out {
					if p.pn < largest-3 || (p.pn < largest && now.Sub(p.at) > 45*time.Millisecond) {
						inflight -= p.size
						e.Lost = append(e.Lost, congestion.LostPacket{PacketNumber: p.pn, Bytes: p.size, NoCongestion: p.mtu})
						continue
					}
					keep = append(keep, p)
				}
				out = keep
				for _, a := range e.Acked {
					if _, ok := q.peek(a.PacketNumber); !ok {
						lostSignals++
					}
				}
				for _, l := range e.Lost {
					if _, ok := q.peek(l.PacketNumber); !ok {
						lostSignals++
					}
				}
				q.OnRTTUpdated()
				q.OnAckEvent(e)
			case k < 9: // PTO with nothing new: QueueProbePacket takes the oldest outstanding silently
				if len(out) > 0 {
					inflight -= out[0].size
					q.OnPTO(now)
					q.OnAckEvent(congestion.AckEvent{Time: now, PriorInFlight: inflight + out[0].size,
						Lost: []congestion.LostPacket{{PacketNumber: out[0].pn, Bytes: out[0].size, NoCongestion: true, Abandoned: true}}})
					out = out[1:]
				}
			}
		}
		if len(q.ring) > 64 {
			t.Errorf("seed %d: ring %d slots with every drop reported", seed, len(q.ring))
		}
		if lostSignals > 0 {
			t.Errorf("seed %d: %d ack/loss reports for evicted packets (ring %d)", seed, lostSignals, len(q.ring))
		}
	}
}
