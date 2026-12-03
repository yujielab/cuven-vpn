package bbr3

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/rand/v2"
	"testing"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go/congestion"
)

// fakeRTT is the connection's RTT statistics as the replay sets them.
type fakeRTT struct{ latest, smoothed, min time.Duration }

func (r *fakeRTT) SmoothedRTT() time.Duration { return r.smoothed }
func (r *fakeRTT) MinRTT() time.Duration      { return r.min }
func (r *fakeRTT) LatestRTT() time.Duration   { return r.latest }

// replayQUIC feeds a recorded trace to the patch 19 adapter as quic-go calls a congestion.Controller (OnRTTUpdated,
// OnCongestionEvent per CE increase, OnAckEvent; OnPTO), and returns the digest of the same outputs replay pins.
func replayQUIC(tr *trace) string {
	q := NewQUIC().(*QUIC)
	q.rng = rand.New(rand.NewPCG(7, 7)) // newTest's seed
	q.exactAppLimited = true            // the sim's sender marks app-limited itself; compare the mapping alone
	rtt := &fakeRTT{}
	q.Start(congestion.State{Now: epoch0, RTT: rtt, MaxDatagramSize: mss})
	sizes := map[uint64]int{}
	h := sha256.New()
	var b [8]byte
	for _, ev := range tr.Events {
		switch ev.Kind {
		case evSend:
			sizes[ev.PN] = ev.Size
			q.OnPacketSent(congestion.SentPacket{Time: ev.At, PacketNumber: int64(ev.PN), Bytes: ev.Size,
				PriorInFlight: ev.InFlight, AckEliciting: true})
		case evPTO:
			q.OnPTO(ev.At)
		case evAck:
			if ev.RTT > 0 {
				rtt.latest = ev.RTT
				q.OnRTTUpdated()
			}
			for range ev.ECNCE {
				q.OnCongestionEvent(0, true)
			}
			a := congestion.AckEvent{Time: ev.At, PriorInFlight: ev.InFlight}
			for _, pn := range ev.Acked {
				a.Acked = append(a.Acked, congestion.AckedPacket{PacketNumber: int64(pn), Bytes: sizes[pn]})
				a.PriorInFlight += sizes[pn]
			}
			for _, pn := range ev.Lost {
				q.OnCongestionEvent(int64(pn), false)
				a.Lost = append(a.Lost, congestion.LostPacket{PacketNumber: int64(pn), Bytes: sizes[pn]})
				a.PriorInFlight += sizes[pn]
			}
			q.OnAckEvent(a)
		}
		c := q.c
		h.Write([]byte{byte(c.mode)})
		binary.BigEndian.PutUint64(b[:], math.Float64bits(c.cwnd))
		h.Write(b[:])
		binary.BigEndian.PutUint64(b[:], math.Float64bits(c.pacingRate))
		h.Write(b[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TestQUICAdapterConformance: through patch 19's interface, every recorded trace gives exactly the outputs pinned
// for the controller driven directly (the adapter adds nothing and loses nothing).
func TestQUICAdapterConformance(t *testing.T) {
	for _, cell := range cells {
		tr := loadTrace(t, cell.name)
		if got := replayQUIC(tr); got != tr.Digest {
			t.Errorf("%s: adapter digest %s, direct %s", cell.name, got, tr.Digest)
		}
	}
}

// TestQUICAdapterGuards: the adapter never trips patch 19's guard (window > 0, a finite pacing rate of at least one
// packet per 64 s) before or after Start, and its ring follows the packets in flight and forgets nothing it needs.
func TestQUICAdapterGuards(t *testing.T) {
	var _ congestion.Controller = NewQUIC()
	q := NewQUIC().(*QUIC)
	q.Start(congestion.State{Now: epoch0, RTT: &fakeRTT{smoothed: 40 * time.Millisecond}, MaxDatagramSize: mss})
	if q.Window() <= 0 || !(q.PacingRate() >= mss/64.0) || math.IsInf(q.PacingRate(), 0) {
		t.Fatalf("after Start: window %d, pacing %v", q.Window(), q.PacingRate())
	}
	// 5000 packets in flight, then all acknowledged in one event: every one is found.
	for pn := range 5000 {
		q.OnPacketSent(congestion.SentPacket{Time: epoch0, PacketNumber: int64(pn), Bytes: mss, PriorInFlight: pn * mss, AckEliciting: true})
	}
	a := congestion.AckEvent{Time: epoch0.Add(40 * time.Millisecond), PriorInFlight: 5000 * mss}
	for pn := range 5000 {
		a.Acked = append(a.Acked, congestion.AckedPacket{PacketNumber: int64(pn), Bytes: mss})
	}
	before := q.c.delivered
	q.OnAckEvent(a)
	if q.c.delivered-before != 5000*mss || len(q.ring) > 16384 {
		t.Fatalf("delivered %v of %d packets; ring %d", q.c.delivered-before, 5000, len(q.ring))
	}
	if q.Window() <= 0 || q.PacingRate() <= 0 {
		t.Fatalf("window %d, pacing %v", q.Window(), q.PacingRate())
	}
	// Unknown packets (sent before Start, or never reported) are ignored; non-ack-eliciting packets are not tracked.
	q.OnPacketSent(congestion.SentPacket{Time: epoch0, PacketNumber: 99999, Bytes: 40})
	q.OnAckEvent(congestion.AckEvent{Time: epoch0.Add(time.Second), Acked: []congestion.AckedPacket{{PacketNumber: 99999, Bytes: 40}, {PacketNumber: 123456, Bytes: mss}}})
	if q.c.delivered-before != 5000*mss {
		t.Fatal("an untracked packet counted as delivered")
	}
	q.SetMaxDatagramSize(1452)
	q.OnPTO(epoch0.Add(2 * time.Second))
	q.OnSpuriousLoss(1)
	if q.Window() <= 0 {
		t.Fatal("window after PTO")
	}
	// Before Start every method is safe and the window is 0 (patch 19 refuses such an install cleanly).
	var fresh QUIC
	fresh.OnPacketSent(congestion.SentPacket{PacketNumber: 1, Bytes: mss, AckEliciting: true})
	fresh.OnAckEvent(congestion.AckEvent{})
	fresh.OnPTO(epoch0)
	if fresh.Window() != 0 || fresh.CanSend(0) {
		t.Fatal("unstarted adapter")
	}
}

// driveQUIC feeds a recorded trace to any patch 19 controller as quic-go would, without inspecting it.
func driveQUIC(ctrl congestion.Controller, tr *trace, sizes map[uint64]int) {
	rtt := &fakeRTT{}
	ctrl.Start(congestion.State{Now: epoch0, RTT: rtt, MaxDatagramSize: mss})
	for _, ev := range tr.Events {
		switch ev.Kind {
		case evSend:
			ctrl.OnPacketSent(congestion.SentPacket{Time: ev.At, PacketNumber: int64(ev.PN), Bytes: ev.Size,
				PriorInFlight: ev.InFlight, AckEliciting: true})
		case evPTO:
			ctrl.OnPTO(ev.At)
		case evAck:
			if ev.RTT > 0 {
				rtt.latest = ev.RTT
				rtt.smoothed = ev.RTT
				ctrl.OnRTTUpdated()
			}
			a := congestion.AckEvent{Time: ev.At, PriorInFlight: ev.InFlight}
			for _, pn := range ev.Lost {
				ctrl.OnCongestionEvent(int64(pn), false)
				a.Lost = append(a.Lost, congestion.LostPacket{PacketNumber: int64(pn), Bytes: sizes[pn]})
				a.PriorInFlight += sizes[pn]
			}
			for _, pn := range ev.Acked {
				ctrl.OnPacketAcked(int64(pn), a.PriorInFlight)
				a.Acked = append(a.Acked, congestion.AckedPacket{PacketNumber: int64(pn), Bytes: sizes[pn]})
				a.PriorInFlight += sizes[pn]
			}
			ctrl.OnAckEvent(a)
		}
		_, _ = ctrl.Window(), ctrl.PacingRate()
	}
}

// benchDrive measures one controller on the clean and lossy traces through patch 19's interface, per ACK event
// (sends included). The fork's NewReno cannot run here: its Start needs the connection's internal RTT statistics,
// so DESIGN17's CPU line against it is measured inside the fork or per transfer in the lab.
func benchDrive(b *testing.B, make func() congestion.Controller) {
	var trs []*trace
	acks := 0
	sizes := map[uint64]int{}
	for _, name := range []string{"clean-10mbit-40ms", "lossy1-10mbit-40ms"} {
		tr := loadTrace(b, name)
		trs = append(trs, tr)
		for _, ev := range tr.Events {
			if ev.Kind == evAck {
				acks++
			}
			if ev.Kind == evSend {
				sizes[ev.PN] = ev.Size
			}
		}
	}
	b.ResetTimer()
	for range b.N {
		for _, tr := range trs {
			driveQUIC(make(), tr, sizes)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(acks), "ns/ack")
}

func BenchmarkPatch19BBR3(b *testing.B) { benchDrive(b, NewQUIC) }

// TestQUICAdapterMarksAppLimited: with less in flight than the window and pacing allow, the adapter marks the
// connection app-limited (the samples then cannot lower max_bw); with the window full it does not.
func TestQUICAdapterMarksAppLimited(t *testing.T) {
	start := func() *QUIC {
		q := NewQUIC().(*QUIC)
		q.Start(congestion.State{Now: epoch0, RTT: &fakeRTT{smoothed: 40 * time.Millisecond}, MaxDatagramSize: mss})
		return q
	}
	q := start()
	q.OnPacketSent(congestion.SentPacket{Time: epoch0, PacketNumber: 1, Bytes: mss, AckEliciting: true})
	q.OnAckEvent(congestion.AckEvent{Time: epoch0.Add(40 * time.Millisecond), PriorInFlight: mss,
		Acked: []congestion.AckedPacket{{PacketNumber: 1, Bytes: mss}}})
	if q.c.appLimited == 0 {
		t.Fatal("one packet in flight under a 10-packet window: not app-limited")
	}
	q = start()
	window := q.c.Window()
	for pn := range window / mss {
		q.OnPacketSent(congestion.SentPacket{Time: epoch0, PacketNumber: int64(pn), Bytes: mss, PriorInFlight: pn * mss, AckEliciting: true})
	}
	q.OnAckEvent(congestion.AckEvent{Time: epoch0.Add(40 * time.Millisecond), PriorInFlight: window})
	if q.c.appLimited != 0 {
		t.Fatal("a full window marked app-limited")
	}
}

// TestQUICAdapterRingStale is R4's probe: one packet that leaves bytes in flight unreported (quic-go's
// QueueProbePacket), then 200k send/ack pairs, must not grow the ring past twice the packets in flight.
func TestQUICAdapterRingStale(t *testing.T) {
	q := NewQUIC().(*QUIC)
	rtt := &fakeRTT{smoothed: 20 * time.Millisecond, latest: 20 * time.Millisecond, min: 20 * time.Millisecond}
	q.Start(congestion.State{Now: epoch0, RTT: rtt, MaxDatagramSize: mss})
	now := epoch0
	q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: 0, Bytes: mss, AckEliciting: true}) // never reported
	const maxInFlight = 1
	for pn := int64(1); pn <= 200_000; pn++ {
		now = now.Add(time.Millisecond)
		q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: mss, AckEliciting: true})
		q.OnAckEvent(congestion.AckEvent{Time: now.Add(20 * time.Millisecond), PriorInFlight: mss,
			Acked: []congestion.AckedPacket{{PacketNumber: pn, Bytes: mss}}})
	}
	if len(q.ring) > max(initialRing, 2*maxInFlight) {
		t.Fatalf("ring grew to %d slots (%d KiB)", len(q.ring), len(q.ring)*int(unsafe.Sizeof(slot{}))/1024)
	}

	// Where the byte count cannot tell (50 packets from before Start stay in the transport's bytes in flight), the
	// age bound still frees the slot: 1 ms sends over 20 ms RTT grow the ring to cover about 90 ms, no further.
	q = NewQUIC().(*QUIC)
	q.Start(congestion.State{Now: epoch0, RTT: rtt, BytesInFlight: 50 * mss, MaxDatagramSize: mss})
	now = epoch0
	q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: 0, Bytes: mss, PriorInFlight: 50 * mss, AckEliciting: true})
	for pn := int64(1); pn <= 200_000; pn++ {
		now = now.Add(time.Millisecond)
		q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: mss, PriorInFlight: 50 * mss, AckEliciting: true})
		q.OnAckEvent(congestion.AckEvent{Time: now.Add(20 * time.Millisecond), PriorInFlight: 51 * mss,
			Acked: []congestion.AckedPacket{{PacketNumber: pn, Bytes: mss}}})
	}
	if len(q.ring) > 128 {
		t.Fatalf("age bound: ring grew to %d slots", len(q.ring))
	}

	// A packet still in flight (younger than the bound, or above the largest acknowledged) is never evicted: 100
	// packets in flight over 20 ms keep all their samples.
	q = NewQUIC().(*QUIC)
	q.Start(congestion.State{Now: epoch0, RTT: rtt, MaxDatagramSize: mss})
	now = epoch0
	for pn := range int64(100) {
		q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: mss, PriorInFlight: int(pn) * mss, AckEliciting: true})
	}
	// Acknowledge the newest first, as reordering would, then send more: the older 99 stay tracked.
	q.OnAckEvent(congestion.AckEvent{Time: now.Add(20 * time.Millisecond), PriorInFlight: 100 * mss,
		Acked: []congestion.AckedPacket{{PacketNumber: 99, Bytes: mss}}})
	for pn := int64(100); pn < 200; pn++ {
		q.OnPacketSent(congestion.SentPacket{Time: now.Add(21 * time.Millisecond), PacketNumber: pn, Bytes: mss, PriorInFlight: int(pn) * mss, AckEliciting: true})
	}
	for pn := range int64(99) {
		if _, ok := q.take(pn); !ok {
			t.Fatalf("packet %d, still in flight, was evicted", pn)
		}
	}
}

// TestQUICAdapterNeverForgetsReported is R4's second probe, a model of quic-go's reporting: packets arrive with
// reordering or are lost on the path, ACKs come as they arrive, loss detection declares packets lost by the packet
// threshold (3, unless reordering disabled it) and the time threshold (9/8 up to 2 × the RTT), and now and then a
// PTO with nothing new takes the oldest outstanding packet out of flight without a report (QueueProbePacket); the
// sending rate changes so the ring is at times sized for a smaller window. No packet still in flight is ever
// forgotten, no acknowledgement or loss is reported for a forgotten one, and the ring stays within four times the
// packets in flight. (This model does not reproduce R4's failures of the collider eviction, which it replaces.)
func TestQUICAdapterNeverForgetsReported(t *testing.T) {
	const rtt = 20 * time.Millisecond
	type pkt struct {
		sent, arrive time.Time
		dropped      bool
	}
	for seed := range uint64(200) {
		rng := rand.New(rand.NewPCG(seed, 7))
		q := NewQUIC().(*QUIC)
		q.Start(congestion.State{Now: epoch0, RTT: &fakeRTT{smoothed: rtt, latest: rtt, min: rtt}, MaxDatagramSize: mss})
		out := map[int64]pkt{}
		var largest int64 = -1
		packetThreshold := rng.IntN(2) == 0
		eighths := []int{1, 2, 4, 8}[rng.IntN(4)]
		now, forgot, maxOut := epoch0, 0, 0
		pn, rate := int64(0), 1
		for step := range 3000 {
			now = now.Add(time.Millisecond)
			if step%300 == 0 { // the window grows and shrinks: the ring is sized for an earlier, smaller one
				rate = rng.IntN(8)
			}
			for range rng.IntN(rate + 1) {
				q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: mss, PriorInFlight: len(out) * mss, AckEliciting: true})
				out[pn] = pkt{sent: now, arrive: now.Add(rtt + time.Duration(rng.IntN(1+int(seed%4)*20))*time.Millisecond), dropped: rng.IntN(30) == 0}
				pn++
			}
			maxOut = max(maxOut, len(out))
			for p := range out { // every packet still in flight is tracked
				if !q.has(p) {
					forgot++
				}
			}
			if len(out) > 0 && rng.IntN(50) == 0 { // a PTO with nothing new: the oldest packet leaves, unreported
				oldest := int64(-1)
				for p := range out {
					if oldest < 0 || p < oldest {
						oldest = p
					}
				}
				delete(out, oldest)
			}
			ev := congestion.AckEvent{Time: now, PriorInFlight: len(out) * mss}
			for p, k := range out {
				if !k.dropped && !k.arrive.After(now) {
					ev.Acked = append(ev.Acked, congestion.AckedPacket{PacketNumber: p, Bytes: mss})
					largest = max(largest, p)
				}
			}
			for _, a := range ev.Acked {
				delete(out, a.PacketNumber)
			}
			lossDelay := rtt * time.Duration(8+eighths) / 8
			for p, k := range out {
				if p < largest && ((packetThreshold && largest-p >= 3) || !k.sent.After(now.Add(-lossDelay))) {
					ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: p, Bytes: mss})
					delete(out, p)
				}
			}
			if len(ev.Acked)+len(ev.Lost) == 0 {
				continue
			}
			for _, a := range ev.Acked {
				if !q.has(a.PacketNumber) {
					forgot++
				}
			}
			for _, l := range ev.Lost {
				if !q.has(l.PacketNumber) {
					forgot++
				}
			}
			q.OnAckEvent(ev)
		}
		if forgot != 0 {
			t.Fatalf("seed %d: %d reports for packets the adapter forgot", seed, forgot)
		}
		if len(q.ring) > max(initialRing, 4*maxOut) {
			t.Fatalf("seed %d: ring %d slots for at most %d packets in flight", seed, len(q.ring), maxOut)
		}
	}
}

// has reports whether the adapter tracks pn.
func (q *QUIC) has(pn int64) bool {
	return pn >= 0 && len(q.ring) > 0 && q.ring[pn&int64(len(q.ring)-1)].pn == pn
}
