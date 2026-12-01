package wg

import "sync"

// sendQueue holds what waits for a carrier's writer goroutine: up to
// dataLimit data items and coverLimit cover items, capsules for the TCP
// carrier and envelopes for the HTTPS/3 carrier. A full queue drops the new
// item, as a full socket buffer drops a UDP packet, so loss reaches the inner
// TCP instead of the tunnel waiting (DESIGN4 §4.4). Cover is taken only while
// no data waits, so it never delays data by more than the write in progress
// (C T12).
type sendQueue struct {
	mu          sync.Mutex
	data        [][]byte
	cover       [][]byte
	dataLimit   int
	coverLimit  int
	writingData bool
	wake        chan struct{}
}

func newSendQueue(dataLimit, coverLimit int) *sendQueue {
	return &sendQueue{dataLimit: dataLimit, coverLimit: coverLimit, wake: make(chan struct{}, 1)}
}

func (q *sendQueue) pushData(item []byte) bool { return q.push(&q.data, q.dataLimit, item) }

func (q *sendQueue) pushCover(item []byte) bool { return q.push(&q.cover, q.coverLimit, item) }

func (q *sendQueue) push(queue *[][]byte, limit int, item []byte) bool {
	q.mu.Lock()
	if len(*queue) >= limit {
		q.mu.Unlock()
		return false
	}
	*queue = append(*queue, item)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

// next waits until items are queued, then appends to buf as many as fit in
// limit bytes (at least one): data in order, then cover if no data is left.
// It reports false once done is closed. The TCP carrier coalesces capsules
// with it.
func (q *sendQueue) next(buf []byte, limit int, done <-chan struct{}) ([]byte, bool) {
	for {
		select {
		case <-done:
			return buf, false
		default:
		}
		q.mu.Lock()
		buf = takeItems(&q.data, buf, limit)
		q.writingData = len(buf) > 0
		if len(q.data) == 0 {
			buf = takeItems(&q.cover, buf, limit)
		}
		q.mu.Unlock()
		if len(buf) > 0 {
			return buf, true
		}
		select {
		case <-q.wake:
		case <-done:
			return buf, false
		}
	}
}

// pop waits until an item is queued and removes the oldest data item, or the
// oldest cover item when no data waits; cover reports which. It reports
// false once done is closed.
func (q *sendQueue) pop(done <-chan struct{}) (item []byte, cover, ok bool) {
	for {
		select {
		case <-done:
			return nil, false, false
		default:
		}
		q.mu.Lock()
		switch {
		case len(q.data) > 0:
			item, ok = popFront(&q.data), true
			q.writingData = true
		case len(q.cover) > 0:
			item, cover, ok = popFront(&q.cover), true, true
		}
		q.mu.Unlock()
		if ok {
			return item, cover, true
		}
		select {
		case <-q.wake:
		case <-done:
			return nil, false, false
		}
	}
}

// takeItems moves items from the front of queue to buf while they fit in
// limit; the first one always fits an empty buf.
func takeItems(queue *[][]byte, buf []byte, limit int) []byte {
	taken := 0
	for _, item := range *queue {
		if len(buf) > 0 && len(buf)+len(item) > limit {
			break
		}
		buf = append(buf, item...)
		taken++
	}
	if taken > 0 {
		rest := copy(*queue, (*queue)[taken:])
		clear((*queue)[rest:])
		*queue = (*queue)[:rest]
	}
	return buf
}

// popFront removes and returns the first item of a non-empty queue.
func popFront(queue *[][]byte) []byte {
	item := (*queue)[0]
	rest := copy(*queue, (*queue)[1:])
	(*queue)[rest] = nil
	*queue = (*queue)[:rest]
	return item
}

// written reports that what next or pop returned was written.
func (q *sendQueue) written() {
	q.mu.Lock()
	q.writingData = false
	q.mu.Unlock()
}

// waiting reports data queued or being written.
func (q *sendQueue) waiting() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.writingData || len(q.data) > 0
}

// coverQueued returns the number of queued cover items.
func (q *sendQueue) coverQueued() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.cover)
}
