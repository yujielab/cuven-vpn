package sendq

import "time"

// Flow scheduling (DESIGN19 REL-4 part 1, page-load latency): a new flow's first packets must not wait behind bulk
// traffic in the same queue. Two mechanisms, both driven by the Tag the pusher gives each item:
//
//   - Flow-start items (a TCP SYN, a QUIC Initial, a DNS query, a flow's first request packets, WireGuard
//     handshakes) are never dropped by CoDel and are admitted up to PrioLimit items past a full queue, in either
//     mode. They are the packets whose loss costs a whole initial RTO (1 s for TCP), not a fast retransmit.
//   - Fair mode (SetFair) replaces the single FIFO with FQ-CoDel (RFC 8290) over the tags' flows: a flow-start lane
//     served first, then per-flow queues by deficit round robin, flows that just became active ahead of flows that
//     stayed busy, each flow with its own CoDel. A full queue drops from the longest flow, not the newcomer. Fair mode
//     reorders items, so only a carrier whose receiver tolerates reordering may use it (the HTTP/3 datagram carrier:
//     envelope v4's 8192-envelope window, WireGuard's own replay window); a strict in-order carrier (TCP) keeps FIFO
//     and gets only the drop exemption.
//
// A flow is only an opaque 64-bit key (a keyed hash the pusher computes); the queue keeps no address.

// Tag is what a pusher knows about an item's inner flow. The zero Tag is "unknown": one shared flow, no priority.
type Tag struct {
	Flow  uint64 // a keyed hash of the inner flow; 0 for items that belong to no inner flow
	Start bool   // the item starts a flow or carries its first request
}

const (
	// PrioLimit bounds the flow-start items admitted past a full queue, and the flow-start lane in fair mode. A
	// burst of new connections (a page load opens 20–50) fits; a SYN flood does not crowd out established flows.
	PrioLimit = 64
	// Quantum is the deficit round robin quantum in bytes: about one full-size envelope.
	Quantum = 1500
	// maxFlows bounds the per-flow queues; beyond it items share flow 0's queue.
	maxFlows = 1024
)

// flowQueue is one flow's items in fair mode.
type flowQueue struct {
	key     uint64
	items   []item
	deficit int
	cs      codelState
	listed  bool // on newFlows or oldFlows
}

// SetFair turns fair mode on or off. Call it before the queue is used; a writer in fair mode should use Pop or
// PopMarked (Next then hands out one item per call).
func (q *Queue) SetFair(on bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fair == on {
		return
	}
	if on {
		// Move what is queued into the fair structures, in order, as flow 0.
		pending := q.data
		q.data = nil
		q.fair = true
		q.flows = map[uint64]*flowQueue{}
		for _, it := range pending {
			q.dataBytes -= len(it.data)
			q.enqueueFairLocked(it, 0)
		}
		return
	}
	var pending []item
	pending = append(pending, q.prio...)
	for _, list := range [][]*flowQueue{q.newFlows, q.oldFlows} {
		for _, f := range list {
			pending = append(pending, f.items...)
		}
	}
	q.prio, q.flows, q.newFlows, q.oldFlows, q.queued, q.fair = nil, nil, nil, nil, 0, false
	q.data = pending
}

// Fair reports whether fair mode is on.
func (q *Queue) Fair() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.fair
}

// StartItems returns the flow-start items pushed so far.
func (q *Queue) StartItems() uint64 { return q.startSeen.Load() }

// pushFairLocked admits it into fair mode's structures, dropping from the longest flow when the queue is full.
func (q *Queue) pushFairLocked(it item, key uint64) bool {
	if it.start && len(q.prio) < PrioLimit {
		q.prio = append(q.prio, it)
		q.queued++
		q.dataBytes += len(it.data)
		return true
	}
	// Not a flow start, or the lane is full: it goes with its flow (a flow start there is still exempt from CoDel).
	if q.queued-len(q.prio) >= q.dataLimit {
		victim := q.longestLocked()
		if victim == nil || victim.key == key && !it.start {
			q.overflow.Add(1)
			return false // the newcomer's own flow is the longest: tail drop, as FIFO would
		}
		// Drop the head of the longest flow (RFC 8290 §4.1.1 drops from the fattest flow).
		head := victim.items[0]
		victim.items[0] = item{}
		victim.items = victim.items[1:]
		q.queued--
		q.dataBytes -= len(head.data)
		q.overflow.Add(1)
		q.signalDequeued()
	}
	q.enqueueFairLocked(it, key)
	return true
}

// enqueueFairLocked appends it to its flow's queue, listing a newly active flow on newFlows.
func (q *Queue) enqueueFairLocked(it item, key uint64) {
	f := q.flows[key]
	if f == nil {
		if len(q.flows) >= maxFlows {
			key = 0
			f = q.flows[0]
		}
		if f == nil {
			f = &flowQueue{key: key}
			q.flows[key] = f
		}
	}
	f.items = append(f.items, it)
	q.queued++
	q.dataBytes += len(it.data)
	if !f.listed {
		f.listed = true
		f.deficit = Quantum
		q.newFlows = append(q.newFlows, f)
	}
}

// longestLocked returns the listed flow with the most queued bytes.
func (q *Queue) longestLocked() *flowQueue {
	var best *flowQueue
	bestBytes := 0
	for _, list := range [][]*flowQueue{q.newFlows, q.oldFlows} {
		for _, f := range list {
			n := 0
			for _, it := range f.items {
				n += len(it.data)
			}
			if len(f.items) > 0 && (best == nil || n > bestBytes) {
				best, bestBytes = f, n
			}
		}
	}
	return best
}

// signalDequeued signals Dequeued.
func (q *Queue) signalDequeued() {
	select {
	case q.dequeued <- struct{}{}:
	default:
	}
}

// dequeueFairLocked is RFC 8290's dequeue with the flow-start lane in front.
func (q *Queue) dequeueFairLocked(now time.Time) (item, bool) {
	if len(q.prio) > 0 {
		head := q.prio[0]
		q.prio[0] = item{}
		q.prio = q.prio[1:]
		if len(q.prio) == 0 {
			q.prio = nil
		}
		q.queued--
		q.dataBytes -= len(head.data)
		q.signalDequeued()
		return head, true
	}
	for {
		list := &q.newFlows
		if len(*list) == 0 {
			list = &q.oldFlows
			if len(*list) == 0 {
				return item{}, false
			}
		}
		f := (*list)[0]
		if f.deficit <= 0 {
			f.deficit += Quantum
			*list = (*list)[1:]
			q.oldFlows = append(q.oldFlows, f)
			continue
		}
		it, ok := q.codelDequeueLocked(&f.cs, &f.items, now)
		if !ok {
			*list = (*list)[1:]
			if list == &q.newFlows && len(q.oldFlows) > 0 {
				// RFC 8290 §4.2: an emptied new flow goes to the old list once, so a flow cannot stay "new" by
				// sending one packet at a time while others wait.
				q.oldFlows = append(q.oldFlows, f)
				continue
			}
			f.listed = false
			delete(q.flows, f.key)
			continue
		}
		f.deficit -= len(it.data)
		return it, true
	}
}
