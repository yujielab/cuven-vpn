package cuventransport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cover"
)

const (
	// h2WriteBuffer bounds one coalesced write of capsules (C §4).
	h2WriteBuffer = 16 << 10
	// h2DataQueue and h2CoverQueue bound the envelopes waiting for the
	// writer; cover is written only while no data waits.
	h2DataQueue  = 64
	h2CoverQueue = 4
)

// h2ConnKey is the context key of the h2ConnState that http.Server's
// ConnContext attaches to every TCP connection.
type h2ConnKey struct{}

// h2ConnState is the relay's view of one TLS connection on the TCP port.
type h2ConnState struct {
	conn net.Conn // The *tls.Conn the server serves.
	slot *tcpSlot // Its admission slot; nil outside serveTCP.
	// claimed is set while, and after, the connection carries a carrier
	// stream: the relay admits one per connection.
	claimed atomic.Bool
}

// serveStream handles an authorized HTTP/2 carrier request and reports
// whether it did (SPEC4 §6.5). Any other request, including one with a wrong
// path or authorization, is left to the caller.
func (h *relayHub) serveStream(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost || r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
		r.TLS.NegotiatedProtocol != h2Protocol || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.Header.Get(http3.CapsuleProtocolHeader) != ConnectUDPCapsuleValue {
		return false
	}
	entry := h.ring.lookupH2(r.URL.EscapedPath())
	if entry == nil {
		return false
	}
	key, ok := entry.copyKey()
	if !ok {
		return false
	}
	defer clear(key)
	session := TLSSessionFromState(*r.TLS)
	authorization, err := HTTPS2Authorization(key, session)
	if err != nil || !hmac.Equal([]byte(authorization), []byte(r.Header.Get("Authorization"))) {
		return false
	}
	state, _ := r.Context().Value(h2ConnKey{}).(*h2ConnState)
	if state == nil || state.conn == nil {
		return false
	}
	if !state.claimed.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		return true
	}
	if !h.acquire() {
		state.claimed.Store(false)
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	defer h.release()
	// From here every way out closes the TCP connection: an authorized one
	// is never evicted, so it must not outlive the stream.
	defer state.conn.Close()
	if state.slot != nil && !state.slot.authorize() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	client, valid, granted, relayHeader := h.negotiate(r.Header.Get(ClientHeader))
	defer h.claim(entry, client, valid, cancel)()
	leave, ok := h.join(entry, cancel)
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	defer leave()
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Time{}) != nil || controller.SetWriteDeadline(time.Time{}) != nil {
		return true
	}
	codec, err := NewHTTPS2Codec(key, session)
	if err != nil {
		return true
	}
	w.Header().Set(http3.CapsuleProtocolHeader, ConnectUDPCapsuleValue)
	w.Header().Set(RelayHeader, relayHeader)
	w.WriteHeader(http.StatusOK)
	if controller.Flush() != nil {
		return true
	}
	carrier := &h2EnvelopeConn{
		w: w, controller: controller, body: r.Body, conn: state.conn,
		tcp: tcpConnOf(state.conn), queue: newCapsuleQueue(), done: make(chan struct{}),
	}
	h.runSession(ctx, cancel, carrier, codec, granted)
	return true
}

// isCarrierShaped reports whether r looks like a TCP carrier request. Such a
// request that was not admitted never reaches the routes; it gets the decoy,
// whose proxy strips the carrier headers.
func isCarrierShaped(r *http.Request) bool {
	return r.Method == http.MethodPost && r.Header.Get(http3.CapsuleProtocolHeader) != ""
}

// h2EnvelopeConn carries one HTTP/2 carrier stream: DATAGRAM capsules in the
// request body and in the response body.
type h2EnvelopeConn struct {
	w          http.ResponseWriter
	controller *http.ResponseController
	body       io.Reader
	conn       net.Conn
	tcp        *net.TCPConn // For the kernel's RTT; nil when unknown.
	queue      *capsuleQueue
	done       chan struct{}
	closed     sync.Once
	minRTT     atomic.Int64
}

func (c *h2EnvelopeConn) serve(ctx context.Context, incoming chan<- []byte) {
	var writer sync.WaitGroup
	writer.Go(func() {
		defer c.close()
		c.writeLoop()
	})
	parser := http3.NewCapsuleParser(c.body)
	var scratch [MaxDatagramSize]byte
read:
	for {
		packet, err := ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil {
			break
		}
		select {
		case incoming <- bytes.Clone(packet):
		case <-ctx.Done():
			break read
		}
	}
	// The writer may wait on the connection, which only the close ends.
	// The handler must not return while it still writes.
	c.close()
	writer.Wait()
}

// writeLoop writes the queued capsules, data first, coalescing the backlog
// into one Write and Flush of at most h2WriteBuffer bytes.
func (c *h2EnvelopeConn) writeLoop() {
	buf := make([]byte, 0, h2WriteBuffer)
	for {
		var ok bool
		buf, ok = c.queue.next(buf[:0], h2WriteBuffer, c.done)
		if !ok {
			return
		}
		_, err := c.w.Write(buf)
		if err == nil {
			err = c.controller.Flush()
		}
		c.queue.written()
		if err != nil {
			return
		}
	}
}

func (c *h2EnvelopeConn) send(envelope []byte) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return errFrame
	}
	c.queue.pushData(appendDatagramCapsule(nil, envelope)) // Dropped when full.
	return nil
}

func (c *h2EnvelopeConn) sendCover(envelope []byte) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return false
	}
	return c.queue.pushCover(appendDatagramCapsule(nil, envelope))
}

func (c *h2EnvelopeConn) maxEnvelope() int { return MaxDatagramSize }

func (c *h2EnvelopeConn) busy() bool {
	if c.queue.waiting() {
		return true
	}
	srtt, ok := tcpSmoothedRTT(c.tcp)
	if !ok || srtt <= 0 {
		return false
	}
	minRTT := time.Duration(c.minRTT.Load())
	if minRTT == 0 || srtt < minRTT {
		c.minRTT.Store(int64(srtt))
		minRTT = srtt
	}
	return cover.Congested(srtt, minRTT)
}

func (c *h2EnvelopeConn) close() {
	c.closed.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// tcpConnOf returns the TCP connection below a served TLS connection, or nil.
func tcpConnOf(conn net.Conn) *net.TCPConn {
	for range 4 {
		switch c := conn.(type) {
		case *net.TCPConn:
			return c
		case *tls.Conn:
			conn = c.NetConn()
		case *limitConn:
			conn = c.Conn
		default:
			return nil
		}
	}
	return nil
}

// capsuleQueue holds the capsules waiting for one carrier writer: up to
// h2DataQueue data capsules and h2CoverQueue cover capsules. A full queue
// drops the new capsule. Cover is taken only while no data waits.
type capsuleQueue struct {
	mu          sync.Mutex
	data        [][]byte
	cover       [][]byte
	writingData bool
	wake        chan struct{}
}

func newCapsuleQueue() *capsuleQueue {
	return &capsuleQueue{wake: make(chan struct{}, 1)}
}

func (q *capsuleQueue) pushData(capsule []byte) bool {
	return q.push(&q.data, h2DataQueue, capsule)
}

func (q *capsuleQueue) pushCover(capsule []byte) bool {
	return q.push(&q.cover, h2CoverQueue, capsule)
}

func (q *capsuleQueue) push(queue *[][]byte, limit int, capsule []byte) bool {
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
func (q *capsuleQueue) next(buf []byte, limit int, done <-chan struct{}) ([]byte, bool) {
	for {
		select {
		case <-done:
			return buf, false
		default:
		}
		q.mu.Lock()
		buf = takeCapsules(&q.data, buf, limit)
		q.writingData = len(buf) > 0
		if len(q.data) == 0 {
			buf = takeCapsules(&q.cover, buf, limit)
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

// takeCapsules moves capsules from the front of queue to buf while they fit
// in limit; the first one always fits an empty buf.
func takeCapsules(queue *[][]byte, buf []byte, limit int) []byte {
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
func (q *capsuleQueue) written() {
	q.mu.Lock()
	q.writingData = false
	q.mu.Unlock()
}

// waiting reports data capsules queued or being written.
func (q *capsuleQueue) waiting() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.writingData || len(q.data) > 0
}
