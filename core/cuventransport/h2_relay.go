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
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

const (
	// h2WriteBuffer bounds one coalesced write of capsules (C §4).
	h2WriteBuffer = 16 << 10
	// h2DataQueue and h2CoverQueue bound the envelopes waiting for the
	// writer; CoDel keeps the data queue from standing (internal/sendq), and
	// cover is written only while no data waits.
	h2DataQueue  = 1024
	h2CoverQueue = 4
)

// tcpHTTP2Config returns the HTTP/2 settings of the relay's TCP port. With
// the carrier, every connection grants relayCarrierWindow per stream and per
// connection, so a carrier's uploads are not capped at the Go default of
// 1 MiB per round trip. A connection holds at most that much unread, and an
// unauthenticated one far less: the carrier's handler reads continuously,
// the decoy proxy reads each body into memory under a relay-wide budget
// before it asks its origin (decoyBodyBudget), the other decoys drop bodies
// at once, and route handlers read what they use and return. Without the
// carrier the defaults stay.
func tcpHTTP2Config(carrier, rome bool) *http.HTTP2Config {
	config := &http.HTTP2Config{MaxConcurrentStreams: decoyMaxStreams}
	if rome {
		config.MaxConcurrentStreams = romeH2MaxStreams
	}
	if carrier || rome {
		config.MaxReceiveBufferPerConnection = relayCarrierWindow
		config.MaxReceiveBufferPerStream = relayCarrierWindow
	}
	return config
}

// h2ConnKey is the context key of the h2ConnState that http.Server's
// ConnContext attaches to every TCP connection.
type h2ConnKey struct{}

// h2ConnState is the relay's view of one TLS connection on the TCP port.
type h2ConnState struct {
	// v4 holds the request values r this connection used for v4 (ENVELOPE-V4 §4.1).
	v4   V4Requests
	conn net.Conn // The *tls.Conn the server serves.
	slot *tcpSlot // Its admission slot; nil outside serveTCP.
	// claimed is set while, and after, the connection carries a carrier
	// stream: the relay admits one per connection.
	claimed atomic.Bool
	// rome is the connection's Rome state (rome_server.go), created on its first Rome-shaped request.
	rome atomic.Pointer[romeConn]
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
	bearer := r.Header.Get("Authorization")
	// ENVELOPE-V4: a client that asks ev4 sends the r-form bearer (r ‖ HMAC), which authorizes the request as the
	// per-session bearer does; only it can derive a v4 key.
	v4Bearer := verifyH2V4Bearer(key, session, bearer)
	authorization, err := HTTPS2Authorization(key, session)
	if !v4Bearer && (err != nil || !hmac.Equal([]byte(authorization), []byte(bearer))) {
		return false
	}
	state, _ := r.Context().Value(h2ConnKey{}).(*h2ConnState)
	if state == nil || state.conn == nil {
		return false
	}
	if stripeJoinRequested(r) {
		return h.serveStripeJoin(w, r, state, session) // one more connection of a striped session (stripe_relay.go)
	}
	if !state.claimed.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		h.counters.refused()
		return true
	}
	if !h.acquire() {
		state.claimed.Store(false)
		w.WriteHeader(http.StatusServiceUnavailable)
		h.counters.refused()
		return true
	}
	defer h.release()
	// From here every way out closes the TCP connection: an authorized one
	// is never evicted, so it must not outlive the stream.
	defer state.conn.Close()
	if state.slot != nil && !state.slot.authorize() {
		w.WriteHeader(http.StatusServiceUnavailable)
		h.counters.refused()
		return true
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	client, valid, granted, relayHeader := h.negotiateTCP(r.Header.Get(ClientHeader))
	if !v4Bearer {
		granted, relayHeader = h.withdraw(granted, relayHeader, NegSetOf(NegEV4, NegE4C))
	}
	defer h.claim(entry, client, valid, cancel)()
	leave, ok := h.join(entry, cancel)
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		h.counters.refused()
		return true
	}
	defer leave()
	// Announce, then raise (h2lite's server): the carrier's windows grow only now that it is authorized.
	if raiser, ok := w.(interface{ RaiseReceiveWindow(stream, conn uint32) }); ok {
		raiser.RaiseReceiveWindow(relayCarrierWindow, relayCarrierWindow)
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Time{}) != nil || controller.SetWriteDeadline(time.Time{}) != nil {
		return true
	}
	codec, err := h2SessionCodec(key, session, bearer, &state.v4, grantedV4(granted))
	if err != nil {
		h.counters.refused()
		return true
	}
	w.Header().Set(http3.CapsuleProtocolHeader, ConnectUDPCapsuleValue)
	relayHeader.set(w.Header())
	setRelayPadding(w.Header(), h.firstFlightPadding)
	// TCP carrier striping (stripe_relay.go; off unless -tcp-stripe): a client that asked gets a striped session.
	var striped *stripeGroup
	if n := stripeGranted(r.Header.Get(StripeHeader)); n > 1 {
		if striped, err = newStripeGroup(w, controller, r.Body, state.conn, key, session, n); err == nil {
			defer striped.close()
			codec.StripeRelaxOrder()
			w.Header().Set(StripeHeader, StripeRequest(n))
		}
	}
	w.WriteHeader(http.StatusOK)
	if controller.Flush() != nil {
		return true
	}
	h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSessions })
	if striped != nil {
		h.runSession(ctx, cancel, striped, codec, granted)
		return true
	}
	carrier := &h2EnvelopeConn{
		w: w, controller: controller, body: r.Body, conn: state.conn,
		tcp: tcpConnOf(state.conn), queue: sendq.New(h2DataQueue, h2CoverQueue), done: make(chan struct{}),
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
	queue      *sendq.Queue
	done       chan struct{}
	closed     sync.Once
	minRTT     atomic.Int64
}

func (c *h2EnvelopeConn) serve(ctx context.Context, incoming chan<- inbound) {
	var writer sync.WaitGroup
	writer.Go(func() {
		defer c.close()
		c.writeLoop()
	})
	parser := http3.NewCapsuleParser(CapsuleReader(c.body))
	var scratch [MaxDatagramSize]byte
read:
	for {
		packet, err := ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil {
			break
		}
		select {
		case incoming <- inbound{packet: bytes.Clone(packet), capsule: true}:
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
	var rttUpdated time.Time
	for {
		var ok bool
		buf, ok = c.queue.Next(buf[:0], h2WriteBuffer, c.done)
		if !ok {
			return
		}
		if now := time.Now(); now.Sub(rttUpdated) >= sendq.RTTUpdate {
			rttUpdated = now
			if rtt, known := tcpSmoothedRTT(c.tcp); known {
				c.queue.SetRTT(rtt)
			}
		}
		_, err := c.w.Write(buf)
		if err == nil {
			err = c.controller.Flush()
		}
		c.queue.Written()
		if err != nil {
			return
		}
	}
}

// full reports whether a data envelope would be dropped now (RelaySkipSealWhenFull).
func (c *h2EnvelopeConn) full() bool { return c.queue.DataFull() }

func (c *h2EnvelopeConn) send(envelope []byte) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return errFrame
	}
	c.queue.PushData(appendDatagramCapsule(nil, envelope)) // Dropped when full.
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
	return c.queue.PushCover(appendDatagramCapsule(nil, envelope))
}

func (c *h2EnvelopeConn) queueDrops() (overflow, codel uint64) { return c.queue.Drops() }

func (c *h2EnvelopeConn) maxEnvelope() int { return MaxDatagramSize }

func (c *h2EnvelopeConn) busy() bool {
	if c.queue.Waiting() {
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
