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

// TestQUICAdapterOnAppLimited: patch 19's app-limited signal marks the controller app-limited until the packets
// then in flight are delivered, and repeated calls (every dry pass while idle) keep the first mark.
func TestQUICAdapterOnAppLimited(t *testing.T) {
	q := NewQUIC().(*QUIC)
	q.Start(congestion.State{Now: epoch0, RTT: &fakeRTT{smoothed: 40 * time.Millisecond}, MaxDatagramSize: mss})
	q.OnPacketSent(congestion.SentPacket{Time: epoch0, PacketNumber: 1, Bytes: mss, AckEliciting: true})
	if q.c.appLimited != 0 {
		t.Fatal("app-limited before the signal")
	}
	q.OnAppLimited(mss)
	mark := q.c.appLimited
	if mark == 0 {
		t.Fatal("OnAppLimited did not mark")
	}
	q.OnAppLimited(mss)
	if q.c.appLimited != mark {
		t.Fatalf("a repeated signal moved the mark %v → %v", mark, q.c.appLimited)
	}
	var fresh QUIC
	fresh.OnAppLimited(mss) // before Start: safe
}

// TestQUICAdapterRingStale is R4's first probe: one packet abandoned by a PTO (quic-go's QueueProbePacket, which
// patch 19 reports as a NoCongestion loss), then 200k send/ack pairs: the ring stays at its first size (the
// abandoned packet's slot is freed, not grown past), and the abandonment is no loss sample.
func TestQUICAdapterRingStale(t *testing.T) {
	q := NewQUIC().(*QUIC)
	rtt := &fakeRTT{smoothed: 20 * time.Millisecond, latest: 20 * time.Millisecond, min: 20 * time.Millisecond}
	q.Start(congestion.State{Now: epoch0, RTT: rtt, MaxDatagramSize: mss})
	now := epoch0
	q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: 0, Bytes: mss, AckEliciting: true})
	q.OnAckEvent(congestion.AckEvent{Time: now.Add(60 * time.Millisecond), PriorInFlight: mss,
		Lost: []congestion.LostPacket{{PacketNumber: 0, Bytes: mss, NoCongestion: true}}})
	if q.c.lostTotal != 0 || q.has(0) {
		t.Fatalf("abandonment: lost %v, still tracked %v", q.c.lostTotal, q.has(0))
	}
	for pn := int64(1); pn <= 200_000; pn++ {
		now = now.Add(time.Millisecond)
		q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: mss, AckEliciting: true})
		q.OnAckEvent(congestion.AckEvent{Time: now.Add(20 * time.Millisecond), PriorInFlight: mss,
			Acked: []congestion.AckedPacket{{PacketNumber: pn, Bytes: mss}}})
	}
	if len(q.ring) > initialRing {
		t.Fatalf("ring grew to %d slots (%d KiB)", len(q.ring), len(q.ring)*int(unsafe.Sizeof(slot{}))/1024)
	}
	// A transport that never reported some packets: maxRing bounds the ring.
	q = NewQUIC().(*QUIC)
	q.Start(congestion.State{Now: epoch0, RTT: rtt, MaxDatagramSize: mss})
	for pn := int64(0); pn < 2*maxRing; pn++ {
		q.OnPacketSent(congestion.SentPacket{Time: epoch0, PacketNumber: pn, Bytes: mss, AckEliciting: true})
	}
	if len(q.ring) != maxRing {
		t.Fatalf("ring %d slots for an unreporting transport", len(q.ring))
	}
}

// TestQUICAdapterSpuriousAbandoned: a late acknowledgement of a packet abandoned without a congestion signal
// (OnSpuriousLoss after a NoCongestion loss) undoes nothing; one of a real loss undoes the recovery (R3).
func TestQUICAdapterSpuriousAbandoned(t *testing.T) {
	q := NewQUIC().(*QUIC)
	q.Start(congestion.State{Now: epoch0, RTT: &fakeRTT{smoothed: 20 * time.Millisecond, latest: 20 * time.Millisecond}, MaxDatagramSize: mss})
	for pn := range int64(20) {
		q.OnPacketSent(congestion.SentPacket{Time: epoch0, PacketNumber: pn, Bytes: mss, PriorInFlight: int(pn) * mss, AckEliciting: true})
	}
	// A real loss puts the controller in recovery.
	q.OnAckEvent(congestion.AckEvent{Time: epoch0.Add(30 * time.Millisecond), PriorInFlight: 20 * mss,
		Acked: []congestion.AckedPacket{{PacketNumber: 5, Bytes: mss}},
		Lost:  []congestion.LostPacket{{PacketNumber: 1, Bytes: mss}}})
	if !q.c.inRecovery {
		t.Fatal("a loss did not start recovery")
	}
	q.OnAckEvent(congestion.AckEvent{Time: epoch0.Add(40 * time.Millisecond), PriorInFlight: 18 * mss,
		Lost: []congestion.LostPacket{{PacketNumber: 0, Bytes: mss, NoCongestion: true, Abandoned: true}}})
	q.OnSpuriousLoss(0)
	if !q.c.inRecovery {
		t.Fatal("the late ACK of an abandoned packet undid the recovery")
	}
	q.OnSpuriousLoss(1)
	if q.c.inRecovery {
		t.Fatal("the late ACK of a lost packet did not undo the recovery")
	}
}

// TestQUICAdapterNeverForgetsReported is R4's second probe, a model of quic-go's reporting: packets arrive with
// reordering or are lost on the path, ACKs come as they arrive, loss detection declares packets lost by the packet
// threshold (3, unless reordering disabled it) and the time threshold (9/8 up to 2 × the RTT), and now and then a
// PTO with nothing new takes the oldest outstanding packet out of flight, reported as a NoCongestion loss
// (QueueProbePacket, patch 19); the sending rate changes so the ring is at times sized for a smaller window. No
// packet still in flight is ever forgotten, no acknowledgement or loss is reported for a forgotten one, and the
// ring stays within four times the packets in flight.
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
		var abandoned []congestion.LostPacket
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
				abandoned = append(abandoned, congestion.LostPacket{PacketNumber: oldest, Bytes: mss, NoCongestion: true, Abandoned: true})
			}
			ev := congestion.AckEvent{Time: now, PriorInFlight: (len(out) + len(abandoned)) * mss, Lost: abandoned}
			abandoned = nil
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

// TestQUICAdapterInstalledWithBytesInFlight: a controller installed mid-connection, with bytes in flight it never
// saw sent, still takes bandwidth samples while the sender never goes idle; before the fix no sample was valid
// (every packet carried delivered time 0), so Startup's pacing stayed at its initial rate for good (shape's TCP-TERM
// upload capped at 2.77 · 10 packets / RTT ≈ 412 KB/s at 82 ms).
func TestQUICAdapterInstalledWithBytesInFlight(t *testing.T) {
	const rtt = 80 * time.Millisecond
	q := NewQUIC().(*QUIC)
	q.Start(congestion.State{Now: epoch0, RTT: &fakeRTT{smoothed: rtt, latest: rtt, min: rtt}, MaxDatagramSize: mss,
		BytesInFlight: 20 * mss})
	initial := q.c.PacingRate()
	inflight := 20 * mss // the pre-install packets, never acknowledged here: the sender is never idle
	var pn int64
	for ms := range 2000 {
		now := epoch0.Add(time.Duration(ms) * time.Millisecond)
		if acked := pn - 80; ms >= 80 && acked >= 0 { // one packet per ms, each acknowledged one RTT later
			q.OnRTTUpdated()
			q.OnAckEvent(congestion.AckEvent{Time: now, PriorInFlight: inflight,
				Acked: []congestion.AckedPacket{{PacketNumber: acked, Bytes: mss}}})
			inflight -= mss
		}
		q.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: mss, PriorInFlight: inflight,
			AckEliciting: true})
		inflight += mss
		pn++
	}
	if q.c.maxBw.get() == 0 || q.c.PacingRate() <= initial {
		t.Fatalf("no bandwidth sample after 2 s: max bw %.0f B/s, pacing %.0f B/s (initial %.0f)", q.c.maxBw.get(),
			q.c.PacingRate(), initial)
	}
}
