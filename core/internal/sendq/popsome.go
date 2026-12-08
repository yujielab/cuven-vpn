package sendq

import "time"

// PopSome is Next for a queue with several writers (TCP carrier striping, cuventransport/stripe.go): it waits until
// items are queued, then removes them in order, data first and cover only when no data is left, calling take for
// each with the queue's lock held, so the order take sees is the order the items left in. take reports whether the
// caller wants more. It reports false once done is closed. pending, when not nil, is asked while the queue is empty:
// when it reports true PopSome returns true although it took nothing (the writer has other work, which Wake
// announces).
//
// The queue's wake-up is one token, which a single writer always finds; with several writers the one that woke
// passes it on when it leaves items behind, so a second writer starts on them while the first writes.
func (q *Queue) PopSome(done <-chan struct{}, pending func() bool, take func(data []byte, cover bool) (more bool)) bool {
	for {
		select {
		case <-done:
			return false
		default:
		}
		q.mu.Lock()
		now := q.now()
		taken, more := 0, true
		for more {
			d, ok := q.dequeueLocked(now)
			if !ok {
				break
			}
			taken++
			q.writingData = true
			more = take(d.data, false)
		}
		for more && q.dataLenLocked() == 0 && len(q.cover) > 0 {
			taken++
			more = take(popFront(&q.cover), true)
		}
		left := q.dataLenLocked() > 0 || len(q.cover) > 0
		q.mu.Unlock()
		if taken > 0 {
			if left {
				q.signal()
			}
			return true
		}
		if pending != nil && pending() {
			return true
		}
		select {
		case <-q.wake:
		case <-done:
			return false
		}
	}
}

// SetCoDel sets CoDel's target and interval directly, for a writer that does not follow the carrier's round trip
// with SetRTT (striping's lab tuning). A target of an hour or more turns CoDel's drops off in practice; the queue's
// length bound stays.
func (q *Queue) SetCoDel(target, interval time.Duration) {
	q.mu.Lock()
	q.target, q.interval = target, interval
	q.mu.Unlock()
}

// Wake wakes one writer waiting in PopSome, for work its pending function reports.
func (q *Queue) Wake() { q.signal() }
