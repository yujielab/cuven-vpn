package cover

import (
	"container/heap"
	"time"
)

// Event is one scheduled cover envelope.
type Event struct {
	At    time.Time
	Class Class
	// Request, when Request.Count > 0, rides in the envelope's body.
	Request Request
}

// Schedule is a min-heap of cover events with micro-burst pacing: events due
// within BurstSpacing of each other leave together, at most a burst at a
// time, and the rest wait. Admission (budget, caps, congestion) is decided
// when an event leaves, so a dropped dummy does not change the schedule's
// shape. The zero value is empty. It is not safe for concurrent use.
type Schedule struct {
	events      eventHeap
	nextAllowed time.Time
}

// Push adds e.
func (s *Schedule) Push(e Event) { heap.Push(&s.events, e) }

// Len returns the number of scheduled events.
func (s *Schedule) Len() int { return len(s.events) }

// Clear drops every scheduled event.
func (s *Schedule) Clear() { s.events = s.events[:0] }

// Next returns when the next event may leave.
func (s *Schedule) Next() (time.Time, bool) {
	if len(s.events) == 0 {
		return time.Time{}, false
	}
	next := s.events[0].At
	if next.Before(s.nextAllowed) {
		next = s.nextAllowed
	}
	return next, true
}

// Due removes and returns the events due at now, or within BurstSpacing of
// it, at most burst of them, and holds back the next ones for gap.
func (s *Schedule) Due(now time.Time, burst int, gap time.Duration) []Event {
	if len(s.events) == 0 || now.Before(s.nextAllowed) {
		return nil
	}
	burst = max(burst, 1)
	var due []Event
	for len(s.events) > 0 && len(due) < burst && !s.events[0].At.After(now.Add(BurstSpacing)) {
		due = append(due, heap.Pop(&s.events).(Event))
	}
	if len(due) > 0 {
		s.nextAllowed = now.Add(gap)
	}
	return due
}

type eventHeap []Event

func (h eventHeap) Len() int           { return len(h) }
func (h eventHeap) Less(i, j int) bool { return h[i].At.Before(h[j].At) }
func (h eventHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)        { *h = append(*h, x.(Event)) }
func (h *eventHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}
