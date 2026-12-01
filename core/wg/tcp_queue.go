package wg

import (
	"sync"

	"github.com/quic-go/quic-go/quicvarint"
)

// appendTCPCapsule frames envelope as an RFC 9297 DATAGRAM capsule (type 0,
// length, context ID 0), the framing of the TCP carrier.
func appendTCPCapsule(envelope []byte) []byte {
	capsule := make([]byte, 0, 1+quicvarint.Len(uint64(1+len(envelope)))+1+len(envelope))
	capsule = quicvarint.Append(capsule, 0) // DATAGRAM.
	capsule = quicvarint.Append(capsule, uint64(1+len(envelope)))
	capsule = append(capsule, 0) // Context ID.
	return append(capsule, envelope...)
}

// tcpQueue holds the capsules waiting for the TCP carrier's writer: up to
// tcpDataQueue data capsules and tcpCoverQueue cover capsules. A full queue
// drops the new capsule. Cover is taken only while no data waits, so it never
// delays data by more than the write in progress (C T12).
type tcpQueue struct {
	mu          sync.Mutex
	data        [][]byte
	cover       [][]byte
	writingData bool
	wake        chan struct{}
}

func newTCPQueue() *tcpQueue {
	return &tcpQueue{wake: make(chan struct{}, 1)}
}

func (q *tcpQueue) pushData(capsule []byte) bool { return q.push(&q.data, tcpDataQueue, capsule) }

func (q *tcpQueue) pushCover(capsule []byte) bool { return q.push(&q.cover, tcpCoverQueue, capsule) }

func (q *tcpQueue) push(queue *[][]byte, limit int, capsule []byte) bool {
	q.mu.Lock()
	if len(*queue) >= limit {
		q.mu.Unlock()
		return false
	}
	*queue = append(*queue, capsule)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

// next waits until capsules are queued, then appends to buf as many as fit
// in limit bytes (at least one): data in order, then cover if no data is
// left. It reports false once done is closed.
func (q *tcpQueue) next(buf []byte, limit int, done <-chan struct{}) ([]byte, bool) {
	for {
		select {
		case <-done:
			return buf, false
		default:
		}
		q.mu.Lock()
		buf = takeTCPCapsules(&q.data, buf, limit)
		q.writingData = len(buf) > 0
		if len(q.data) == 0 {
			buf = takeTCPCapsules(&q.cover, buf, limit)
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

// takeTCPCapsules moves capsules from the front of queue to buf while they
// fit in limit; the first one always fits an empty buf.
func takeTCPCapsules(queue *[][]byte, buf []byte, limit int) []byte {
	taken := 0
	for _, capsule := range *queue {
		if len(buf) > 0 && len(buf)+len(capsule) > limit {
			break
		}
		buf = append(buf, capsule...)
		taken++
	}
	if taken > 0 {
		rest := copy(*queue, (*queue)[taken:])
		clear((*queue)[rest:])
		*queue = (*queue)[:rest]
	}
	return buf
}

// written reports that the buffer from next was written.
func (q *tcpQueue) written() {
	q.mu.Lock()
	q.writingData = false
	q.mu.Unlock()
}

// waiting reports data capsules queued or being written.
func (q *tcpQueue) waiting() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.writingData || len(q.data) > 0
}

// coverQueued returns the number of queued cover capsules.
func (q *tcpQueue) coverQueued() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.cover)
}
