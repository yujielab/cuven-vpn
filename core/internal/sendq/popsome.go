package sendq

// PopSome is Next for a queue with several writers (TCP carrier striping, cuventransport/stripe.go): it waits until
// items are queued, then removes them in order, data first and cover only when no data is left, calling take for
// each with the queue's lock held, so the order take sees is the order the items left in. take reports whether the
// caller wants more. It reports false once done is closed.
//
// The queue's wake-up is one token, which a single writer always finds; with several writers the one that woke
// passes it on when it leaves items behind, so a second writer starts on them while the first writes.
func (q *Queue) PopSome(done <-chan struct{}, take func(data []byte, cover bool) (more bool)) bool {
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
		select {
		case <-q.wake:
		case <-done:
			return false
		}
	}
}
