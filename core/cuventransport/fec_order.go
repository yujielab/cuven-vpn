package cuventransport

import (
	"slices"
	"time"
)

// R18 robustness, a PROPOSAL behind a switch (default off): ordered release for LOSSY-1 ("有序修复").
//
// LOSSY-1 repairs and resends lost tunnel packets, but it hands every packet to the inner stack the moment it
// arrives. The inner TCP therefore still sees the hole behind a lost packet for the few milliseconds (a repair) to
// one round trip (a resend) the recovery takes, counts duplicate ACKs or a RACK timeout, retransmits and halves its
// window: "the inner sender's own recovery wins the race" (handoff/shield-lossy1.md), which is why loss repair
// alone gained only a few tens of percent on the bridge. Ordered release closes that race on the receiving side:
// a packet that arrives past a gap waits until the gap is filled (by a repair, a resend or a late arrival) or a
// deadline of about two round trips passes, and packets leave in sequence order. The inner TCP then sees a short
// delay instead of a loss, as it does over a link layer with ARQ (LTE RLC acknowledged mode works this way).
//
// With it the sender also keeps its resend ring at every level (so a gap is resent even while no repairs flow) and
// answers a second NACK for the same source; the receiver NACKs every lost seq (not only with a decoder) and NACKs
// the head gap once more after one round trip. Nothing changes on the wire: SeqData, Repair and the NACK TLV are
// LOSSY-1's. Both sides must run it for the full effect (NegRC with NegFEC), but each receiver's reordering is local.
//
// Costs: a held packet is copied (only while a gap is open); at most fecOrderWindow packets are held per session
// (about 2.8 MB worst case at 1392 B, reached only when a gap coincides with a burst of that many packets); the ARQ
// ring grows from 256 to fecOrderRing sources per session while SeqData flows.

const (
	// fecOrderWindow bounds the packets held behind a gap; a packet further ahead than this releases the gap.
	fecOrderWindow = 2048
	// fecOrderRing is the ARQ ring of an ordered session's sender: the sources of 2·RTT + 50 ms at the rates and
	// round trips it is meant for (20 Mbit/s of 1280 B packets is about 2000 per second).
	fecOrderRing = 1024
	// fecOrderResends is how many times an ordered sender answers NACKs for one source.
	fecOrderResends = 2
	fecOrderMinHold = 60 * time.Millisecond
	fecOrderMaxHold = 400 * time.Millisecond
)

// fecOrderHold is how long the head gap may hold later packets at smoothed RTT srtt: two resend cycles (a cycle is
// the reorder window, the NACK's trip and the resend's trip).
func fecOrderHold(srtt time.Duration) time.Duration {
	return min(max(2*srtt+6*fecReorder, fecOrderMinHold), fecOrderMaxHold)
}

type fecHeld struct {
	msg     []byte
	at      time.Duration
	present bool
}

// fecOrder is the receiver's ordered-release state (under FECSession.mu).
type fecOrder struct {
	on      bool
	started bool
	next    uint32 // the next seq to release
	hi      uint32 // the highest seq held (valid while count > 0)
	count   int
	slots   []fecHeld     // fecOrderWindow, by seq % fecOrderWindow; allocated on the first hold
	gapAt   time.Duration // when the gap at next was first seen (valid while count > 0)
	renack  bool          // the head gap was NACKed a second time
	sink    func([]byte)  // takes releases made by the timer, outside the lock
	out     [][]byte      // releases made by the timer in this tick
	// counters (tests and the lab's stats)
	held, filled, expired uint64
}

// SetOrdered turns ordered release on for this session (before any traffic). sink takes the packets the timer
// releases (a gap filled by no arrival: the deadline); it is called without the session's lock and must not block.
func (s *FECSession) SetOrdered(sink func(msg []byte)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ord.on, s.ord.sink = true, sink
}

// OrderStats returns the packets held behind a gap so far, the gaps filled (a repair, a resend or a late arrival)
// and the gaps given up at the deadline.
func (s *FECSession) OrderStats() (held, filled, expired uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ord.held, s.ord.filled, s.ord.expired
}

// orderLocked takes the message of seq (empty for a report-only SeqData) in arrival order and calls deliver with
// what may leave now, in sequence order.
func (s *FECSession) orderLocked(seq uint32, msg []byte, now time.Duration, deliver func([]byte)) {
	o := &s.ord
	if !o.started {
		o.started, o.next = true, seq
	}
	d := int32(seq - o.next)
	switch {
	case d < 0:
		// Behind the release point: a late first copy of a seq given up, or a second copy (WireGuard's replay
		// filter drops that one). Either way holding it helps nobody.
		if len(msg) > 0 {
			deliver(msg)
		}
		return
	case d == 0:
		if len(msg) > 0 {
			deliver(msg)
		}
		o.next++
		if o.count > 0 {
			o.filled++
			s.drainLocked(now, deliver)
		}
		return
	case d >= fecOrderWindow:
		// Too far ahead to hold (a long outage of this direction): give up everything before it.
		s.flushLocked(deliver)
		if len(msg) > 0 {
			deliver(msg)
		}
		o.next = seq + 1
		return
	}
	if o.slots == nil {
		o.slots = make([]fecHeld, fecOrderWindow)
	}
	h := &o.slots[seq%fecOrderWindow]
	if h.present {
		return // a second copy of a held seq
	}
	h.msg, h.at, h.present = append(h.msg[:0], msg...), now, true
	if o.count == 0 {
		o.gapAt, o.renack, o.hi = now, false, seq
	} else if int32(seq-o.hi) > 0 {
		o.hi = seq
	}
	o.count++
	o.held++
}

// drainLocked releases the held packets that follow the release point without a gap; when a gap stops it, that gap
// becomes the head gap, first seen when the oldest packet held past it arrived.
func (s *FECSession) drainLocked(now time.Duration, deliver func([]byte)) {
	o := &s.ord
	for o.count > 0 {
		h := &o.slots[o.next%fecOrderWindow]
		if !h.present {
			break
		}
		if len(h.msg) > 0 {
			deliver(h.msg)
		}
		h.present = false
		o.count--
		o.next++
	}
	if o.count == 0 {
		return
	}
	o.renack, o.gapAt = false, now
	for q := o.next; int32(o.hi-q) >= 0; q++ {
		if h := &o.slots[q%fecOrderWindow]; h.present {
			o.gapAt = min(o.gapAt, h.at)
		}
	}
}

// flushLocked releases everything held, in order, giving up every gap.
func (s *FECSession) flushLocked(deliver func([]byte)) {
	o := &s.ord
	for q := o.next; o.count > 0; q++ {
		h := &o.slots[q%fecOrderWindow]
		if !h.present {
			continue
		}
		if len(h.msg) > 0 {
			deliver(h.msg)
		}
		h.present = false
		o.count--
		o.next = q + 1
	}
}

// orderTickLocked is the timer's part: the head gap is NACKed a second time after one resend cycle, and given up
// at the deadline (the packets it held leave through sink, after the lock is released: orderFlushOut).
func (s *FECSession) orderTickLocked(now time.Duration) {
	o := &s.ord
	if !o.on || o.count == 0 {
		return
	}
	srtt, _ := s.port.RTT()
	age := now - o.gapAt
	if !o.renack && age >= srtt+3*fecReorder {
		o.renack = true
		for q, n := o.next, 0; int32(o.hi-q) > 0 && n < 64; q++ {
			if !o.slots[q%fecOrderWindow].present && (s.dec == nil || !s.dec.Present(q)) {
				s.addNackLocked(q)
				n++
			}
		}
	}
	for o.count > 0 && now-o.gapAt >= fecOrderHold(srtt) {
		o.expired++
		for !o.slots[o.next%fecOrderWindow].present {
			o.next++
		}
		s.drainLocked(now, func(m []byte) { o.out = append(o.out, append([]byte(nil), m...)) })
	}
}

// orderTakeOut returns the timer's releases for delivery outside the lock.
func (s *FECSession) orderTakeOut() (out [][]byte, sink func([]byte)) {
	o := &s.ord
	if len(o.out) == 0 {
		return nil, nil
	}
	out, o.out = o.out, nil
	if s.coverMsgs { // P6 (fec_cover.go): released cover is dropped here
		out = slices.DeleteFunc(out, s.isCoverMessage)
	}
	return out, o.sink
}
