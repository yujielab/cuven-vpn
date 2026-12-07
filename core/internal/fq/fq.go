// Package fq is the tunnel's per-flow fair queue in front of encryption (FQ-TUNNEL.md, B9 U): the client's inner IP
// packets wait here, one bucket per inner flow, before wireguard-go encrypts them. Buckets are served by deficit
// round robin with new flows first and each runs its own CoDel (RFC 8290's FQ-CoDel), so a bulk upload's standing
// queue no longer delays a game's, a call's or a page load's packets behind it.
//
// Packets are reordered only between flows and only before encryption, so the wire is unchanged: WireGuard numbers
// what it encrypts in the order it reads it. The flow hash uses a random key per queue that is never stored or sent.
// With one flow the queue is a CoDel FIFO, as the carrier's queue is today.
package fq

import (
	"encoding/binary"
	"hash/maphash"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Buckets is the number of flow buckets (RFC 8290's default).
	Buckets = 1024
	// Quantum is the bytes a bucket may send per round: one full-size inner packet.
	Quantum = 1514
	// Target and Interval are CoDel's defaults; SetRTT widens them like the carrier queue's (internal/sendq).
	Target      = 5 * time.Millisecond
	Interval    = 100 * time.Millisecond
	MaxInterval = time.Second
)

type packet struct {
	data []byte
	at   time.Time
}

type bucket struct {
	queue   []packet
	bytes   int
	deficit int
	list    int8 // 0 none, 1 new, 2 old
	// CoDel (RFC 8289) state.
	firstAbove time.Time
	dropNext   time.Time
	count      int
	lastCount  int
	dropping   bool
}

// Queue is the fair queue. It is safe for concurrent use by any number of producers and one consumer.
type Queue struct {
	mu        sync.Mutex
	seed      maphash.Seed
	buckets   [Buckets]*bucket
	newFlows  []int
	oldFlows  []int
	bytes     int
	limit     int
	target    time.Duration
	interval  time.Duration
	now       func() time.Time
	wake      chan struct{}
	overflow  atomic.Uint64
	codel     atomic.Uint64
	flowsSeen atomic.Uint64
}

// New returns an empty queue holding at most limit bytes.
func New(limit int) *Queue {
	return &Queue{seed: maphash.MakeSeed(), limit: limit, target: Target, interval: Interval, now: time.Now,
		wake: make(chan struct{}, 1)}
}

// SetClock replaces the clock (tests). Call it before use.
func (q *Queue) SetClock(now func() time.Time) { q.now = now }

// SetRTT sets CoDel's interval to the carrier's smoothed round trip within [Interval, MaxInterval] and the target to
// 5 % of it, at least Target (as internal/sendq does). Zero keeps the defaults.
func (q *Queue) SetRTT(rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	interval := min(max(rtt, Interval), MaxInterval)
	q.mu.Lock()
	q.interval, q.target = interval, max(interval/20, Target)
	q.mu.Unlock()
}

// Wake is signalled when a packet is pushed.
func (q *Queue) Wake() <-chan struct{} { return q.wake }

// Push queues a copy of pkt (an inner IP packet). When the queue is over its byte limit it drops from the head of
// the fattest bucket (RFC 8290 §4.1), which may be pkt's own.
func (q *Queue) Push(pkt []byte) {
	idx := q.flow(pkt)
	now := q.now()
	q.mu.Lock()
	b := q.buckets[idx]
	if b == nil {
		b = &bucket{}
		q.buckets[idx] = b
	}
	b.queue = append(b.queue, packet{data: append([]byte(nil), pkt...), at: now})
	b.bytes += len(pkt)
	q.bytes += len(pkt)
	if b.list == 0 {
		b.list, b.deficit = 1, Quantum
		q.newFlows = append(q.newFlows, idx)
		q.flowsSeen.Add(1)
	}
	for q.bytes > q.limit {
		q.dropFattestLocked()
	}
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *Queue) dropFattestLocked() {
	fat, most := -1, 0
	for i, b := range q.buckets {
		if b != nil && b.bytes > most {
			fat, most = i, b.bytes
		}
	}
	if fat < 0 {
		q.bytes = 0
		return
	}
	b := q.buckets[fat]
	head := b.queue[0]
	b.queue[0] = packet{}
	b.queue = b.queue[1:]
	b.bytes -= len(head.data)
	q.bytes -= len(head.data)
	q.overflow.Add(1)
}

// Pop returns the next packet to send, or nil when the queue is empty (after any CoDel drops).
func (q *Queue) Pop() []byte {
	now := q.now()
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		var list *[]int
		switch {
		case len(q.newFlows) > 0:
			list = &q.newFlows
		case len(q.oldFlows) > 0:
			list = &q.oldFlows
		default:
			return nil
		}
		idx := (*list)[0]
		b := q.buckets[idx]
		if b.deficit <= 0 {
			b.deficit += Quantum
			*list = (*list)[1:]
			b.list = 2
			q.oldFlows = append(q.oldFlows, idx)
			continue
		}
		data := q.dequeueLocked(b, now)
		if data == nil {
			*list = (*list)[1:]
			if list == &q.newFlows && len(q.oldFlows) > 0 {
				// An emptied new flow goes to the end of the old list, so it cannot starve the old ones by
				// returning as new (RFC 8290 §4.2).
				b.list = 2
				q.oldFlows = append(q.oldFlows, idx)
			} else {
				b.list = 0
				q.buckets[idx] = nil // lazily freed: memory follows the active flows
			}
			continue
		}
		b.deficit -= len(data)
		return data
	}
}

// dequeueLocked is RFC 8289's dequeue for one bucket.
func (q *Queue) dequeueLocked(b *bucket, now time.Time) []byte {
	data, okToDrop := q.headLocked(b, now)
	if data == nil {
		b.dropping = false
		return nil
	}
	if b.dropping {
		if !okToDrop {
			b.dropping = false
		}
		for b.dropping && !now.Before(b.dropNext) {
			q.codel.Add(1)
			b.count++
			data, okToDrop = q.headLocked(b, now)
			if data == nil {
				b.dropping = false
				return nil
			}
			if !okToDrop {
				b.dropping = false
			} else {
				b.dropNext = q.controlLaw(b.dropNext, b.count)
			}
		}
		return data
	}
	if okToDrop {
		q.codel.Add(1)
		data, _ = q.headLocked(b, now)
		b.dropping = true
		if delta := b.count - b.lastCount; delta > 1 && now.Sub(b.dropNext) < 16*q.interval {
			b.count = delta
		} else {
			b.count = 1
		}
		b.dropNext = q.controlLaw(now, b.count)
		b.lastCount = b.count
	}
	return data
}

// headLocked removes b's head and reports whether its sojourn stayed above the target for a whole interval.
func (q *Queue) headLocked(b *bucket, now time.Time) ([]byte, bool) {
	if len(b.queue) == 0 {
		b.firstAbove = time.Time{}
		return nil, false
	}
	head := b.queue[0]
	b.queue[0] = packet{}
	b.queue = b.queue[1:]
	b.bytes -= len(head.data)
	q.bytes -= len(head.data)
	sojourn := now.Sub(head.at)
	if sojourn < q.target || len(b.queue) == 0 {
		b.firstAbove = time.Time{}
		return head.data, false
	}
	if b.firstAbove.IsZero() {
		b.firstAbove = now.Add(q.interval)
		return head.data, false
	}
	return head.data, !now.Before(b.firstAbove)
}

func (q *Queue) controlLaw(t time.Time, count int) time.Time {
	return t.Add(time.Duration(float64(q.interval) / math.Sqrt(float64(count))))
}

// Bytes returns the bytes queued.
func (q *Queue) Bytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes
}

// Stats returns the drops (byte limit, CoDel) and the flows that became active so far.
func (q *Queue) Stats() (overflow, codel, flows uint64) {
	return q.overflow.Load(), q.codel.Load(), q.flowsSeen.Load()
}

// flow returns pkt's bucket: a keyed hash of protocol, addresses and, for TCP and UDP first fragments, ports.
// Anything unparsable shares bucket 0.
func (q *Queue) flow(pkt []byte) int {
	var h maphash.Hash
	h.SetSeed(q.seed)
	var proto byte
	var l4 []byte
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		ihl := int(pkt[0]&0x0f) * 4
		proto = pkt[9]
		h.Write(pkt[12:20])
		// Ports only from an unfragmented packet or a first fragment: later fragments carry none and use the
		// address pair's bucket (reassembly does not need the fragments in order).
		if ihl >= 20 && len(pkt) >= ihl+4 && binary.BigEndian.Uint16(pkt[6:8])&0x3fff == 0 {
			l4 = pkt[ihl : ihl+4]
		}
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		proto = pkt[6] // the first next header; extension headers keep the address pair only
		h.Write(pkt[8:40])
		l4 = pkt[40:min(len(pkt), 44)]
	default:
		return 0
	}
	h.WriteByte(proto)
	if (proto == 6 || proto == 17) && len(l4) == 4 {
		h.Write(l4)
	}
	return int(h.Sum64() % Buckets)
}
