package wg

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/h2lite"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// tcpDialOptions configures one TCP carrier connection. The carrier manager
// (unit 1) fills it; the fields are fixed by SPEC4.
type tcpDialOptions struct {
	// endpoint is the relay address: the QR host's address and port.
	endpoint netip.AddrPort
	// authority is the :authority of the request, as for HTTPS/3: the
	// server name (or IP literal) and the QR port.
	authority string
	// serverName is the TLS server name. No SNI is sent for an IP literal.
	serverName string
	// roots verifies the relay certificate when pin is empty; nil selects
	// the system roots.
	roots *x509.CertPool
	// pin, when set, is the SHA-256 digest of the relay's leaf certificate
	// and alone authenticates the relay.
	pin      []byte
	relayKey []byte
	// policy pads envelopes; nil selects the default buckets.
	policy cuventransport.SizePolicy
	hint   netpath.Hint
	// sessionCache resumes TLS sessions; it is shared per profile.
	sessionCache utls.ClientSessionCache
	// client is sent as the Cuven-Client request header.
	client cuventransport.ClientFeatures
}

var (
	// errTCPCarrierRejected: the relay answered the carrier request with a
	// status other than 200, or with 200 but without the capsule protocol.
	errTCPCarrierRejected = fmt.Errorf("%w (TCP carrier)", ErrRelayRejected)
	// errTCPCarrierNoResponse: the relay sent no response headers within the
	// authorize deadline. An origin behind an older relay's decoy can do
	// this; carrier selection treats it like errTCPCarrierRejected.
	errTCPCarrierNoResponse = errors.New("Cuven relay did not answer the TCP carrier request")
	// errTCPCarrierUnavailable is returned by the Step 0 stub only.
	errTCPCarrierUnavailable = errors.New("TCP carrier is not available in this build")
	// errTCPCarrierBusy: the relay answered 503. It is not a rejection: the
	// outage continues and the carrier is retried (SPEC4 §3.5).
	errTCPCarrierBusy = errors.New("Cuven relay is busy (TCP carrier)")
)

const (
	// tcpAuthorizeTimeout bounds authorize when the manager's context has
	// no earlier deadline.
	tcpAuthorizeTimeout = 4 * time.Second
	// tcpWriteBuffer bounds one coalesced write of capsules.
	tcpWriteBuffer = 16 << 10
	// tcpDataQueue and tcpCoverQueue bound the envelopes waiting for the
	// writer: a full queue drops the new envelope, CoDel keeps the data
	// queue from standing (internal/sendq), and cover is written only while
	// no data waits.
	tcpDataQueue  = 1024
	tcpCoverQueue = 4
	// tcpReceiveQueue holds received envelopes; a full queue drops. Bursts
	// faster than one scheduling slice need the room (BENCH7).
	tcpReceiveQueue = 1024
	// A connection that lost the carrier race stays open, idle, for a
	// random time in [tcpAbandonMin, tcpAbandonMax), as a browser's
	// spare connection would.
	tcpAbandonMin = 2 * time.Second
	tcpAbandonMax = 8 * time.Second
)

// tcpStageError names the stage that failed and wraps the cause for
// errors.Is, without printing it: causes can contain addresses.
type tcpStageError struct {
	stage string
	err   error
}

func (e *tcpStageError) Error() string { return "Cuven TCP carrier: " + e.stage + " failed" }
func (e *tcpStageError) Unwrap() error { return e.err }

// tcpCarrier is the TCP fallback carrier: uTLS with a Chrome ClientHello,
// HTTP/2, and one POST stream of RFC 9297 DATAGRAM capsules.
type tcpCarrier struct {
	opts        tcpDialOptions
	tcp         *net.TCPConn
	counter     *countingConn
	tls         *utls.UConn
	keyExchange tls.CurveID

	// ctx ends when the carrier closes; it is the context of the stream.
	ctx    context.Context
	cancel context.CancelFunc
	closed sync.Once
	// sealed is H6 (hotpath.go) for this carrier: data envelopes come sealed with the capsule header's room in
	// front, so the capsule is the sealed buffer.
	sealed bool

	mu     sync.Mutex // Guards client and closeBody.
	client io.Closer  // *h2lite.ClientConn or x/net's *http2.ClientConn
	// closeBody ends the request body (the upstream half of the stream).
	closeBody func()

	features atomic.Pointer[cuventransport.RelayFeatures]
	// bearer is the request's authorization (the r-form one when the client asked ev4).
	bearer   string
	incoming chan []byte
	queue    *sendq.Queue
	minRTT   atomic.Int64 // Smallest kernel SRTT seen.
	received atomic.Uint64
	// striped is set once the relay granted a striped session (tcp_stripe.go).
	striped atomic.Bool
}

var _ carrierConn = (*tcpCarrier)(nil)

// dialTCPCarrier runs phase 1: TCP and the TLS handshake, with nothing sent
// at the HTTP/2 layer yet.
func dialTCPCarrier(ctx context.Context, o tcpDialOptions) (*tcpCarrier, error) {
	if !o.endpoint.IsValid() || len(o.relayKey) != cuventransport.KeySize {
		return nil, errors.New("Cuven TCP carrier: invalid options")
	}
	serverName := o.serverName
	if serverName == "" {
		if host, _, err := net.SplitHostPort(o.authority); err == nil {
			serverName = host
		}
	}
	if addr, err := netip.ParseAddr(serverName); err == nil {
		serverName = addr.WithZone("").String()
	}
	conn, err := netpath.DialTCP(ctx, o.endpoint, o.hint)
	if err != nil {
		return nil, &tcpStageError{stage: "TCP connection", err: err}
	}
	counter := &countingConn{Conn: conn}
	tlsOptions := chrometls.Options{
		ServerName: serverName, RootCAs: o.roots, Pin: o.pin, SessionCache: o.sessionCache,
		ClientRandom: mirageClientRandom(o.relayKey), // PROBE-1 (mirage_token.go)
	}
	client, err := chrometls.Client(ctx, counter, tlsOptions)
	if err != nil && tlsOptions.ClientRandom != nil && errors.Is(err, chrometls.ErrClientRandom) {
		// The hello could not carry the token (a persona uTLS cannot re-marshal): once more without it, as before.
		conn.Close()
		if conn, err = netpath.DialTCP(ctx, o.endpoint, o.hint); err != nil {
			return nil, &tcpStageError{stage: "TCP connection", err: err}
		}
		counter = &countingConn{Conn: conn}
		tlsOptions.ClientRandom = nil
		client, err = chrometls.Client(ctx, counter, tlsOptions)
	}
	if err != nil {
		return nil, &tcpStageError{stage: "TLS handshake", err: err}
	}
	carrierCtx, cancel := context.WithCancel(context.Background())
	return &tcpCarrier{
		opts: o, tcp: conn, counter: counter, tls: client, keyExchange: chrometls.KeyExchange(client),
		ctx: carrierCtx, cancel: cancel,
		incoming: make(chan []byte, tcpReceiveQueue), queue: sendq.New(tcpDataQueue, tcpCoverQueue),
		sealed: hotSealedCapsule.Load(),
	}, nil
}

// authorize runs phase 2: the HTTP/2 preface and the POST request in one
// flight, then the response. It returns the stream's envelope codec, with the
// size policy applied, or an error wrapping errTCPCarrierRejected or
// errTCPCarrierNoResponse.
func (c *tcpCarrier) authorize(ctx context.Context) (*cuventransport.Codec, error) {
	return c.authorizeCoalesced(ctx, nil)
}

// authorizeCoalesced is authorize with the held WireGuard initiation as the request body's first capsule, sent in
// the request's flight (DESIGN15 I2b, DESIGN19 REL-1a). The relay reads the body only once it has authorized the
// request.
func (c *tcpCarrier) authorizeCoalesced(ctx context.Context, initiation []byte) (*cuventransport.Codec, error) {
	ctx, cancel := context.WithTimeout(ctx, tcpAuthorizeTimeout)
	defer cancel()
	codec, err := c.request(ctx, initiation)
	if err == nil {
		codec, err = c.envelopeV4(codec)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	if c.striped.Load() {
		codec.StripeRelaxOrder() // a striped session reorders within the resequencer's bounds (tcp_stripe.go)
	}
	return codec, nil
}

func (c *tcpCarrier) request(ctx context.Context, initiation []byte) (*cuventransport.Codec, error) {
	session := chrometls.Session(c.tls)
	authorization, err := cuventransport.HTTPS2Authorization(c.opts.relayKey, session)
	if c.opts.client.Bits.Has(cuventransport.NegEV4) {
		// ENVELOPE-V4: the r-form bearer, the only way to a TCP v4 key (envelope_v4.go).
		authorization, err = cuventransport.HTTPS2AuthorizationV4(c.opts.relayKey, session)
	}
	if err != nil {
		return nil, &tcpStageError{stage: "authorization", err: err}
	}
	c.bearer = authorization
	codec, err := cuventransport.NewHTTPS2Codec(c.opts.relayKey, session)
	if err != nil {
		return nil, &tcpStageError{stage: "session key", err: err}
	}
	var early []byte
	if initiation != nil {
		envelope, err := codec.WithSizePolicy(c.opts.policy).SealLimit(cuventransport.ClientToServer, cuventransport.Data,
			initiation, cuventransport.MaxDatagramSize)
		if err != nil {
			return nil, &tcpStageError{stage: "coalesced handshake", err: err}
		}
		early = appendTCPCapsule(envelope)
	}
	if tcpCarrierH2lite.Load() {
		return c.requestH2lite(ctx, authorization, codec, early)
	}
	client, err := chrometls.NewHTTP2ClientConn(c.tls)
	if err != nil {
		return nil, &tcpStageError{stage: "HTTP/2", err: err}
	}
	body, bodyWriter := io.Pipe()
	c.mu.Lock()
	c.client, c.closeBody = client, func() { _ = bodyWriter.CloseWithError(net.ErrClosed) }
	c.mu.Unlock()
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	request := (&http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   c.opts.authority,
			Path:   cuventransport.StreamPathForKey(c.opts.relayKey),
		},
		Host: c.opts.authority,
		Header: http.Header{
			"Authorization":             {authorization},
			http3.CapsuleProtocolHeader: {cuventransport.ConnectUDPCapsuleValue},
			"Content-Type":              {"application/octet-stream"},
			cuventransport.ClientHeader: {c.opts.client.Header()},
			// x/net omits the header when it is empty.
			"User-Agent": {""},
		},
		// The body stays open for the life of the carrier; nothing is
		// written to it before the response headers arrive, except a
		// coalesced WireGuard initiation (early).
		Body:          body,
		ContentLength: -1,
	}).WithContext(c.ctx) // The stream lives as long as the carrier.
	if n := stripeWanted(); n > 0 {
		request.Header[cuventransport.StripeHeader] = []string{cuventransport.StripeRequest(n)} // 实验性 (tcp_stripe.go)
	}
	type result struct {
		response *http.Response
		err      error
	}
	results := make(chan result, 1)
	go func() {
		defer crash.Guard("wg/tcp_carrier:259")
		response, err := client.RoundTrip(request)
		results <- result{response, err}
	}()
	// The early capsule goes as the transport reads the body, behind the headers; writeLoop starts only after it,
	// so the two never interleave. A failed request ends the pipe (closeBody), which ends this write.
	earlyDone := make(chan struct{})
	if early != nil {
		go func() {
			defer crash.Guard("wg/tcp_carrier:267")
			defer close(earlyDone)
			_, _ = bodyWriter.Write(early)
		}()
	} else {
		close(earlyDone)
	}
	var response *http.Response
	select {
	case r := <-results:
		if r.err != nil {
			return nil, &tcpStageError{stage: "request", err: r.err}
		}
		response = r.response
	case <-ctx.Done():
		go func() {
			defer crash.Guard("wg/tcp_carrier:282")
			if r := <-results; r.response != nil {
				r.response.Body.Close()
			}
		}()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errTCPCarrierNoResponse
		}
		return nil, ctx.Err()
	}
	switch {
	case response.StatusCode == http.StatusServiceUnavailable:
		response.Body.Close()
		return nil, errTCPCarrierBusy
	case response.StatusCode != http.StatusOK:
		response.Body.Close()
		return nil, fmt.Errorf("%w (HTTP %d)", errTCPCarrierRejected, response.StatusCode)
	case strings.TrimSpace(response.Header.Get(http3.CapsuleProtocolHeader)) != cuventransport.ConnectUDPCapsuleValue:
		response.Body.Close()
		return nil, fmt.Errorf("%w (no capsule protocol)", errTCPCarrierRejected)
	}
	c.storeRelayFeatures(response.Header)
	if c.startStripe(response.Header, response.Body, bodyWriter, earlyDone) {
		return codec.WithSizePolicy(c.opts.policy), nil // a striped session's links read and write (tcp_stripe.go)
	}
	crash.Go("wg/tcp_carrier:304 c.readLoop", func() { c.readLoop(response.Body) })
	go func() {
		defer crash.Guard("wg/tcp_carrier:305")
		select {
		case <-earlyDone:
		case <-c.ctx.Done():
			return
		}
		c.writeLoop(bodyWriter)
	}()
	return codec.WithSizePolicy(c.opts.policy), nil
}

// tcpCarrierH2lite selects h2lite (Cuven's own HTTP/2, DESIGN15 I1) for the carrier's HTTP/2 layer instead of
// x/net. Its first flight is byte-for-byte the length of x/net's (TestTCPCarrierH2liteFirstFlight); x/net stays as
// the fallback until the h2lite oracle has passed everywhere.
var tcpCarrierH2lite atomic.Bool

// tcpFirstFlightPadding pads the carrier request's HEADERS frame (RFC 9113 PADDED, which every server accepts) by a
// random 1 to 256 bytes, so the first flight's length varies (D14-P5c, 实验性; h2lite only). The persona lengths it
// should eventually follow come from X0's captures; until then the length is uniform.
var tcpFirstFlightPadding atomic.Bool

// requestH2lite is request's HTTP/2 layer on h2lite: the same request, settings and windows as x/net's.
func (c *tcpCarrier) requestH2lite(ctx context.Context, authorization string, codec *cuventransport.Codec, early []byte) (*cuventransport.Codec, error) {
	client := h2lite.NewClientConn(c.tls, h2lite.DefaultClientConfig(cuventransport.TCPCarrierWindow))
	c.mu.Lock()
	c.client = client
	c.mu.Unlock()
	if c.ctx.Err() != nil {
		client.Close()
		return nil, net.ErrClosed
	}
	stream, err := client.NewStream(ctx, h2lite.Request{
		Method: http.MethodPost, Scheme: "https", Authority: c.opts.authority,
		Path: cuventransport.StreamPathForKey(c.opts.relayKey),
		Pad:  firstFlightPad(),
		// x/net's order: these four in its map order are equal in length; User-Agent "" is omitted as x/net does.
		Header: []h2lite.HeaderField{
			{Name: "authorization", Value: authorization},
			{Name: "capsule-protocol", Value: cuventransport.ConnectUDPCapsuleValue},
			{Name: "content-type", Value: "application/octet-stream"},
			{Name: "cuven-client", Value: c.opts.client.Header()},
		},
	})
	if err != nil {
		return nil, &tcpStageError{stage: "request", err: err}
	}
	c.mu.Lock()
	c.closeBody = func() { _ = stream.Close() }
	c.mu.Unlock()
	// The early capsule is written beside the wait for the response, as on x/net: a write that waits for flow
	// control never holds authorization past ctx, and a relay that answers first is classified by its answer.
	earlyDone := make(chan struct{})
	if early != nil {
		go func() {
			defer crash.Guard("wg/tcp_carrier:358")
			defer close(earlyDone)
			_, _ = stream.Write(early)
		}()
	} else {
		close(earlyDone)
	}
	response, err := stream.Response(ctx)
	if err != nil {
		stream.Close()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errTCPCarrierNoResponse
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &tcpStageError{stage: "request", err: err}
	}
	switch {
	case response.Status == http.StatusServiceUnavailable:
		stream.Close()
		return nil, errTCPCarrierBusy
	case response.Status != http.StatusOK:
		stream.Close()
		return nil, fmt.Errorf("%w (HTTP %d)", errTCPCarrierRejected, response.Status)
	case strings.TrimSpace(response.Get("capsule-protocol")) != cuventransport.ConnectUDPCapsuleValue:
		stream.Close()
		return nil, fmt.Errorf("%w (no capsule protocol)", errTCPCarrierRejected)
	}
	c.storeRelayFeatures(response.HTTPHeader())
	crash.Go("wg/tcp_carrier:388 c.readLoop", func() { c.readLoop(stream) })
	go func() {
		defer crash.Guard("wg/tcp_carrier:389")
		select {
		case <-earlyDone:
		case <-c.ctx.Done():
			return
		}
		c.writeLoop(stream)
	}()
	return codec.WithSizePolicy(c.opts.policy), nil
}

// storeRelayFeatures parses the relay's answer header: the one place both HTTP/2 layers (x/net and h2lite) read
// the relay's grants from, so a change to the negotiation (WP-NEG's ParseRelayHeaders) reaches both.
func (c *tcpCarrier) storeRelayFeatures(header http.Header) {
	features := cuventransport.ParseRelayHeaders(header, c.opts.client)
	c.features.Store(&features)
}

// firstFlightPad is the padding of the request's HEADERS: 0, or 1..MaxPad with tcpFirstFlightPadding.
func firstFlightPad() int {
	if !tcpFirstFlightPadding.Load() {
		return 0
	}
	return 1 + rand.IntN(h2lite.MaxPad)
}

// readLoop queues the envelopes of the response body until the stream ends.
func (c *tcpCarrier) readLoop(body io.ReadCloser) {
	defer c.Close()
	defer body.Close()
	parser := http3.NewCapsuleParser(cuventransport.CapsuleReader(body))
	var scratch [cuventransport.MaxDatagramSize]byte
	for {
		envelope, err := cuventransport.ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil {
			return
		}
		select {
		case c.incoming <- bytes.Clone(envelope):
		default:
		}
	}
}

// writeLoop writes the queued capsules to the request body: data first,
// with the backlog coalesced into one write of at most tcpWriteBuffer bytes.
func (c *tcpCarrier) writeLoop(body io.Writer) {
	defer c.Close()
	buf := make([]byte, 0, tcpWriteBuffer)
	var rttUpdated time.Time
	for {
		var ok bool
		buf, ok = c.queue.Next(buf[:0], tcpWriteBuffer, c.ctx.Done())
		if !ok {
			return
		}
		if now := time.Now(); now.Sub(rttUpdated) >= sendq.RTTUpdate {
			rttUpdated = now
			if info, known := c.kernelInfo(); known {
				c.queue.SetRTT(info.srtt)
			}
		}
		_, err := body.Write(buf)
		c.queue.Written()
		if err != nil {
			return
		}
	}
}

// abandon closes a phase 1 connection that lost the carrier race. It stays
// open, idle, for a random 2 to 8 seconds first.
func (c *tcpCarrier) abandon() {
	delay := tcpAbandonMin + rand.N(tcpAbandonMax-tcpAbandonMin)
	time.AfterFunc(delay, func() { c.Close() })
}

func (c *tcpCarrier) kind() Carrier { return CarrierTCP }

func (c *tcpCarrier) readPacket() ([]byte, error) {
	select {
	case packet := <-c.incoming:
		return packet, nil
	case <-c.ctx.Done():
		return nil, net.ErrClosed
	}
}

// full reports whether a data envelope would be dropped now (SkipSealWhenFull).
func (c *tcpCarrier) full() bool { return c.queue.DataFull() }

func (c *tcpCarrier) writePacket(envelope []byte) error {
	return c.writeTagged(envelope, false, sendq.Tag{})
}

// writeTagged is writePacket with the envelope's inner-flow tag (flow_sched.go): in order, so only the flow-start
// drop exemption applies.
func (c *tcpCarrier) writeTagged(envelope []byte, _ bool, tag sendq.Tag) error {
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	if len(envelope) == 0 || len(envelope) > cuventransport.MaxDatagramSize {
		return errors.New("Cuven TCP carrier: invalid envelope size")
	}
	c.queue.PushDataTagged(appendTCPCapsule(envelope), false, tag) // Dropped when full.
	return nil
}

func (c *tcpCarrier) writeCover(envelope []byte) bool {
	if c.ctx.Err() != nil || len(envelope) == 0 || len(envelope) > cuventransport.MaxDatagramSize {
		return false
	}
	return c.queue.PushCover(appendTCPCapsule(envelope))
}

// tcpCapsuleHeadroom is the most a DATAGRAM capsule header takes in front of an envelope: type 0, a two-byte
// length (an envelope is at most MaxDatagramSize, below 16384) and context ID 0.
const tcpCapsuleHeadroom = 4

// sealHeadroom and writeSealed make the carrier a sealedWriter (H6).
func (c *tcpCarrier) sealHeadroom() int {
	if !c.sealed {
		return -1
	}
	return tcpCapsuleHeadroom
}

func (c *tcpCarrier) writeSealed(buf []byte, headroom int, _ bool, tag sendq.Tag) error {
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	n := len(buf) - headroom
	if headroom != tcpCapsuleHeadroom || n <= 0 || n > cuventransport.MaxDatagramSize {
		return errors.New("Cuven TCP carrier: invalid envelope size")
	}
	start := headroom - 2 - quicvarint.Len(uint64(1+n))
	header := quicvarint.Append(buf[start:start], 0) // DATAGRAM.
	header = quicvarint.Append(header, uint64(1+n))
	_ = append(header, 0)                           // Context ID.
	c.queue.PushDataTagged(buf[start:], false, tag) // Dropped when full (a flow start only past sendq.PrioLimit).
	return nil
}

// holdWake and releaseWake make the carrier a batchWriter (H5).
func (c *tcpCarrier) holdWake() bool {
	c.queue.Hold()
	return true
}

func (c *tcpCarrier) releaseWake() { c.queue.Release() }

// appendTCPCapsule frames envelope as an RFC 9297 DATAGRAM capsule (type 0,
// length, context ID 0), the framing of the TCP carrier.
func appendTCPCapsule(envelope []byte) []byte {
	capsule := make([]byte, 0, 1+quicvarint.Len(uint64(1+len(envelope)))+1+len(envelope))
	capsule = quicvarint.Append(capsule, 0) // DATAGRAM.
	capsule = quicvarint.Append(capsule, uint64(1+len(envelope)))
	capsule = append(capsule, 0) // Context ID.
	return append(capsule, envelope...)
}

func (c *tcpCarrier) maxEnvelope() int { return cuventransport.MaxDatagramSize }

func (c *tcpCarrier) stats() carrierStats {
	s := carrierStats{queued: c.queue.Waiting(), keyExchange: c.keyExchange}
	if info, ok := c.kernelInfo(); ok {
		s.srtt, s.rttvar = info.srtt, info.rttvar
		s.packetsSent, s.packetsLost = info.segmentsOut, info.retransmits
		s.packetsReceived = info.segmentsIn
		s.bytesSent, s.bytesReceived = info.bytesSent, info.bytesReceived
	} else {
		// The socket's reads and writes stand in for segments: fewer under
		// load, as each moves a buffer of them, but enough for the demand
		// floor of a TCP A/B (endTrial), which would otherwise never
		// record a verdict.
		c.noteReceived(c.counter.reads.Load())
		s.packetsSent, s.packetsReceived = c.counter.writes.Load(), c.received.Load()
		s.bytesSent, s.bytesReceived = c.counter.written.Load(), c.counter.read.Load()
	}
	s.minRTT = time.Duration(c.minRTT.Load())
	return s
}

func (c *tcpCarrier) packetsReceived() uint64 {
	if _, ok := c.kernelInfo(); !ok {
		c.noteReceived(c.counter.reads.Load())
	}
	return c.received.Load()
}

// kernelInfo reads the kernel's counters and folds them into the minimum
// RTT and the received segment count.
func (c *tcpCarrier) kernelInfo() (tcpInfo, bool) {
	info, ok := readTCPInfo(c.tcp)
	if !ok {
		return info, false
	}
	c.noteReceived(info.segmentsIn)
	if info.srtt > 0 {
		for {
			current := c.minRTT.Load()
			if current != 0 && current <= int64(info.srtt) || c.minRTT.CompareAndSwap(current, int64(info.srtt)) {
				break
			}
		}
	}
	return info, true
}

// noteReceived raises the received count to n; it never decreases, also
// when the kernel counters become unreadable after close.
func (c *tcpCarrier) noteReceived(n uint64) {
	for {
		current := c.received.Load()
		if n <= current || c.received.CompareAndSwap(current, n) {
			return
		}
	}
}

func (c *tcpCarrier) relayFeatures() cuventransport.RelayFeatures {
	if features := c.features.Load(); features != nil {
		return *features
	}
	return cuventransport.RelayFeatures{}
}

func (c *tcpCarrier) migrate(context.Context, netpath.Hint) error {
	return netpath.ErrMigrationUnsupported
}

func (c *tcpCarrier) done() <-chan struct{} { return c.ctx.Done() }

func (c *tcpCarrier) Close() error {
	c.closed.Do(func() {
		c.cancel()
		c.mu.Lock()
		closeBody, client := c.closeBody, c.client
		c.mu.Unlock()
		if closeBody != nil {
			closeBody()
		}
		if client != nil {
			_ = client.Close()
		}
		if c.tls != nil {
			_ = c.tls.Close()
		}
	})
	return nil
}

// tcpInfo are the kernel's counters of one TCP connection (tcp_info_*.go).
type tcpInfo struct {
	srtt, rttvar                         time.Duration
	segmentsIn, segmentsOut, retransmits uint64
	bytesSent, bytesReceived             uint64
	// outOfOrder counts segments that arrived ahead of a hole (Linux: packets; Darwin: bytes over a nominal
	// segment), the receiver's view of loss on the path from the relay (tcp_stripe.go's adaptive rule).
	outOfOrder uint64
}

// countingConn counts what the TCP connection reads and writes, for systems
// without kernel TCP counters: reads and writes are the calls that moved
// data, read and written the bytes.
type countingConn struct {
	net.Conn
	reads, read, writes, written atomic.Uint64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.reads.Add(1)
		c.read.Add(uint64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.writes.Add(1)
		c.written.Add(uint64(n))
	}
	return n, err
}

// sideSession, sideAuthorization and sideRoundTrip make the carrier a sideRequester (DESIGN19 PRIV-1): one more
// HTTP/2 stream on the carrier's TLS connection, beside the carrier's stream, on either HTTP/2 layer.
func (c *tcpCarrier) sideSession() cuventransport.TLSSession { return chrometls.Session(c.tls) }

func (c *tcpCarrier) sideAuthorization(relayKey []byte) (string, error) {
	return cuventransport.HTTPS2Authorization(relayKey, c.sideSession())
}

func (c *tcpCarrier) sideRoundTrip(ctx context.Context, path, authorization string, body []byte, limit int) (int, []byte, error) {
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	switch client := client.(type) {
	case *h2lite.ClientConn:
		stream, err := client.NewStream(ctx, h2lite.Request{
			Method: http.MethodPost, Scheme: "https", Authority: c.opts.authority, Path: path,
			Header: []h2lite.HeaderField{
				{Name: "authorization", Value: authorization},
				{Name: "content-type", Value: "application/octet-stream"},
				{Name: "content-length", Value: strconv.Itoa(len(body))},
			},
		})
		if err != nil {
			return 0, nil, err
		}
		defer stream.Close()
		stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
		defer stop()
		if _, err := stream.Write(body); err != nil {
			return 0, nil, err
		}
		if err := stream.CloseWrite(); err != nil {
			return 0, nil, err
		}
		response, err := stream.Response(ctx)
		if err != nil {
			return 0, nil, err
		}
		answer, err := io.ReadAll(io.LimitReader(stream, int64(limit)+1))
		if err != nil {
			return 0, nil, err
		}
		return response.Status, answer, nil
	case interface {
		RoundTrip(*http.Request) (*http.Response, error)
	}:
		request := (&http.Request{
			Method: http.MethodPost,
			URL:    &url.URL{Scheme: "https", Host: c.opts.authority, Path: path},
			Host:   c.opts.authority,
			Header: http.Header{
				"Authorization": {authorization},
				"Content-Type":  {"application/octet-stream"},
				"User-Agent":    {""},
			},
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
		}).WithContext(ctx)
		response, err := client.RoundTrip(request)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		answer, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
		if err != nil {
			return 0, nil, err
		}
		return response.StatusCode, answer, nil
	default:
		return 0, nil, net.ErrClosed
	}
}

// readsOwned makes the carrier an ownedReader (H3): readLoop clones each capsule's envelope.
func (c *tcpCarrier) readsOwned() bool { return true }
