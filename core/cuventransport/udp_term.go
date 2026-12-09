package cuventransport

import (
	"context"
	"crypto/hmac"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// UDP termination in 标准 (docs/design/UDP-TERM.md; 实验性, off unless the relay offers NEG utm with -udp-termination):
// an authorized carrier session granted trm and utm may open RFC 9298 CONNECT-UDP requests on its own connection,
// one per device UDP flow. The relay opens a UDP socket toward the flow's destination (UDPTermEgress) and forwards
// HTTP/3 datagrams (context ID 0) both ways, and DATAGRAM capsules on the request stream when a payload does not fit
// a datagram. Anything unverified is the decoy's. Nothing is logged or persisted; the counters hold totals only.

// UDPTermPathPrefix is the start of a UDP-TERM request's path: RFC 9298's default template,
// /.well-known/masque/udp/{target_host}/{target_port}/.
const UDPTermPathPrefix = "/.well-known/masque/udp/"

// UDPTermCapsuleDatagram is the DATAGRAM capsule type (RFC 9297 §3.5).
const UDPTermCapsuleDatagram http3.CapsuleType = 0

// UDPTermMaxPayload bounds one UDP payload either way (the largest UDP payload over IPv4).
const UDPTermMaxPayload = 65507

// UDPTermIdle is a backstop: it closes a flow with no datagram either way for this long. The egress's NAT
// timeouts (session B: 30 s without a reply, 120 s after one) close flows first, through ReadFromDestination's
// net.ErrClosed. Nanoseconds.
var UDPTermIdle = func() *atomic.Int64 { var n atomic.Int64; n.Store(int64(5 * time.Minute)); return &n }()

// UDPTermPath returns the request path of a flow to destination (an address, never a name).
func UDPTermPath(destination netip.AddrPort) string {
	return UDPTermPathPrefix + url.PathEscape(destination.Addr().Unmap().String()) + "/" +
		strconv.Itoa(int(destination.Port())) + "/"
}

// ParseUDPTermPath returns the destination of a UDP-TERM request path; false when path is not one (a name, a
// malformed address or port, port 0, a query).
func ParseUDPTermPath(path string) (netip.AddrPort, bool) {
	rest, ok := strings.CutPrefix(path, UDPTermPathPrefix)
	if !ok {
		return netip.AddrPort{}, false
	}
	host, rest, ok := strings.Cut(rest, "/")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, rest, ok := strings.Cut(rest, "/")
	if !ok || rest != "" {
		return netip.AddrPort{}, false
	}
	host, err := url.PathUnescape(host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(p)), true
}

// AppendUDPTermDatagram appends an HTTP datagram's payload (after the quarter stream ID): context ID, then payload.
func AppendUDPTermDatagram(b []byte, contextID uint64, payload []byte) []byte {
	return append(quicvarint.Append(b, contextID), payload...)
}

// ParseUDPTermDatagram splits an HTTP datagram's payload into its context ID and UDP payload.
func ParseUDPTermDatagram(b []byte) (uint64, []byte, bool) {
	id, n, err := quicvarint.Parse(b)
	if err != nil {
		return 0, nil, false
	}
	return id, b[n:], true
}

// AppendUDPTermCapsule appends a DATAGRAM capsule carrying contextID and payload.
func AppendUDPTermCapsule(b []byte, contextID uint64, payload []byte) []byte {
	b = quicvarint.Append(b, uint64(UDPTermCapsuleDatagram))
	b = quicvarint.Append(b, uint64(quicvarint.Len(contextID)+len(payload)))
	return AppendUDPTermDatagram(b, contextID, payload)
}

// ReadUDPTermCapsule reads the next DATAGRAM capsule from p, skipping other capsule types (RFC 9297: unknown ones
// are ignored). buf receives the capsule's value when it fits; a larger DATAGRAM capsule is an error.
func ReadUDPTermCapsule(p *http3.CapsuleParser, buf []byte) (contextID uint64, payload []byte, err error) {
	for {
		typ, r, err := p.Next()
		if err != nil {
			return 0, nil, err
		}
		if typ != UDPTermCapsuleDatagram {
			if err := r.Discard(); err != nil {
				return 0, nil, err
			}
			continue
		}
		n := r.Remaining()
		if n > int64(len(buf)) {
			return 0, nil, errors.New("UDP-TERM: capsule too large")
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return 0, nil, err
		}
		id, payload, ok := ParseUDPTermDatagram(buf[:n])
		if !ok {
			return 0, nil, errors.New("UDP-TERM: malformed capsule")
		}
		return id, payload, nil
	}
}

// IsUDPTermRequest reports whether r is shaped as a UDP-TERM request: Extended CONNECT connect-udp on HTTP/3 to a
// path under UDPTermPathPrefix.
func IsUDPTermRequest(r *http.Request) bool {
	return r.Method == http.MethodConnect && r.Proto == ConnectUDPProtocol &&
		strings.HasPrefix(r.URL.EscapedPath(), UDPTermPathPrefix)
}

var (
	// ErrUDPTermPolicy refuses a flow by the egress policy (403).
	ErrUDPTermPolicy = errors.New("UDP-TERM: destination prohibited")
	// ErrUDPTermLimit refuses a flow by a limit (503: the device sends the flow through WireGuard).
	ErrUDPTermLimit = errors.New("UDP-TERM: limit")
)

// UDPTermEgress opens terminated UDP flows toward destinations (UDP-TERM). Session B owns the relay's
// implementation (RelayConfig.UDPTermEgress); nil uses the default (the TCP-TERM egress policy, per-session and
// global flow caps, a connected UDP socket from the exit address).
type UDPTermEgress interface {
	// Open admits one flow of session to dst and returns its socket. It refuses with an error wrapping
	// ErrUDPTermPolicy (403) or ErrUDPTermLimit (503); any other error answers 502.
	Open(ctx context.Context, session UDPTermSession, dst netip.AddrPort) (UDPTermFlow, error)
}

// UDPTermSession identifies the carrier session a flow belongs to (per-session limits and accounting).
type UDPTermSession interface {
	ID() uint64            // unique per carrier session for the relay's life
	Done() <-chan struct{} // closed when the carrier session ends
}

// UDPTermFlow is one flow's socket toward its destination.
type UDPTermFlow interface {
	// WriteToDestination sends one datagram. A rate limit may drop it (nil error: a UDP loss).
	WriteToDestination(p []byte) error
	// ReadFromDestination reads one datagram from the destination only (other sources are filtered).
	ReadFromDestination(p []byte) (int, error)
	// Close frees the flow's place and its socket; it unblocks ReadFromDestination.
	Close() error
}

// UDPTermFlowIO is a terminated flow's datagram path; contextID is the RFC 9298 context ID.
type UDPTermFlowIO interface {
	Send(contextID uint64, payload []byte) error
	Receive(ctx context.Context) (contextID uint64, payload []byte, err error)
}

// UDPTermFlowPath is optional on the UDPTermFlowIO given to UDPTermWrap: the carrier connection's state (session C's
// loss gate and FEC room).
type UDPTermFlowPath interface {
	DatagramRoom() int                 // largest HTTP/3 datagram payload after the context ID (0 if unknown)
	RTT() (srtt, minRTT time.Duration) // the carrier connection's
	Packets() (sent, lost uint64)      // the carrier connection's QUIC ConnectionStats counts
}

// udpTermRoom is the datagram room after the quarter stream ID and a 1-byte context ID; 0 without a connection.
func udpTermRoom(stream interface{ StreamID() quic.StreamID }, conn *quic.Conn) int {
	if conn == nil {
		return 0
	}
	return max(conn.MaxDatagramPayload()-quicvarint.Len(uint64(stream.StreamID())/4)-1, 0)
}

func udpTermRTT(conn *quic.Conn) (time.Duration, time.Duration) {
	if conn == nil {
		return 0, 0
	}
	st := conn.ConnectionStats()
	return st.SmoothedRTT, st.MinRTT
}

func udpTermPackets(conn *quic.Conn) (uint64, uint64) {
	if conn == nil {
		return 0, 0
	}
	st := conn.ConnectionStats()
	return st.PacketsSent, st.PacketsLost
}

// UDPTermRoom, UDPTermRTT and UDPTermPackets are the same for the client (wg).
func UDPTermRoom(stream interface{ StreamID() quic.StreamID }, conn *quic.Conn) int {
	return udpTermRoom(stream, conn)
}
func UDPTermRTT(conn *quic.Conn) (time.Duration, time.Duration) { return udpTermRTT(conn) }
func UDPTermPackets(conn *quic.Conn) (uint64, uint64)           { return udpTermPackets(conn) }

// UDPTermWrap, nil by default, wraps a flow's datagram path on the relay (session C: FEC). An implementation may
// send on its own context IDs (the relay's are odd, RFC 9298 §4) and must pass context 0 through.
var UDPTermWrap func(flow UDPTermFlowIO) UDPTermFlowIO

// udpTermDefaultSessionFlows and udpTermDefaultFlowCost bound the default egress: per session (the client's UDP
// pool holds 48 non-DNS flows) and globally from host memory, as TCP-TERM's cap.
const (
	udpTermDefaultSessionFlows = 64
	udpTermDefaultFlowCost     = 128 << 10
)

// udpTermEgress is the default UDPTermEgress.
type udpTermEgress struct {
	egress *egressPolicy
	exits  []netip.Addr
	limit  int64
	mu     sync.Mutex
	active int64
	per    map[uint64]int
	// listen opens the flow's socket (tests replace it).
	listen func(dst netip.AddrPort) (*net.UDPConn, error)
}

func newUDPTermEgress(egress *egressPolicy, exits []netip.Addr, maxPeers int, budget int64) *udpTermEgress {
	limit := min(int64(maxPeers)*udpTermDefaultSessionFlows, budget/udpTermDefaultFlowCost)
	e := &udpTermEgress{egress: egress, exits: exits, limit: max(limit, 1), per: map[uint64]int{}}
	e.listen = e.dial
	return e
}

// dial opens a connected UDP socket to dst, from the exit address of dst's family when one is set.
func (e *udpTermEgress) dial(dst netip.AddrPort) (*net.UDPConn, error) {
	var local *net.UDPAddr
	for _, exit := range e.exits {
		if exit.Unmap().Is4() == dst.Addr().Is4() {
			local = &net.UDPAddr{IP: exit.Unmap().AsSlice()}
		}
	}
	return net.DialUDP("udp", local, net.UDPAddrFromAddrPort(dst))
}

func (e *udpTermEgress) Open(ctx context.Context, session UDPTermSession, dst netip.AddrPort) (UDPTermFlow, error) {
	if !e.egress.allowed(dst) {
		return nil, ErrUDPTermPolicy
	}
	id := session.ID()
	e.mu.Lock()
	if e.active >= e.limit || e.per[id] >= udpTermDefaultSessionFlows {
		e.mu.Unlock()
		return nil, ErrUDPTermLimit
	}
	e.active++
	e.per[id]++
	e.mu.Unlock()
	release := func() {
		e.mu.Lock()
		e.active--
		if e.per[id]--; e.per[id] <= 0 {
			delete(e.per, id)
		}
		e.mu.Unlock()
	}
	conn, err := e.listen(dst)
	if err != nil {
		release()
		return nil, err
	}
	if local, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		// One of the host's own addresses: the kernel sends from the destination address itself.
		if l := local.AddrPort().Addr().Unmap(); l == dst.Addr() && !e.egress.exempt(dst.Addr()) {
			_ = conn.Close()
			release()
			return nil, ErrUDPTermPolicy
		}
	}
	return &udpTermSocket{conn: conn, release: release}, nil
}

// udpTermSocket is the default egress's flow: a connected socket, so the kernel filters other sources.
type udpTermSocket struct {
	conn    *net.UDPConn
	release func()
	once    sync.Once
}

func (s *udpTermSocket) WriteToDestination(p []byte) error {
	if _, err := s.conn.Write(p); errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil // anything else (ICMP unreachable, a full buffer, too large) is a UDP loss, not the flow's end
}

func (s *udpTermSocket) ReadFromDestination(p []byte) (int, error) {
	for {
		n, err := s.conn.Read(p)
		if err != nil && isConnRefused(err) {
			continue // an ICMP port unreachable for an earlier datagram
		}
		return n, err
	}
}

func (s *udpTermSocket) Close() error {
	err := s.conn.Close()
	s.once.Do(s.release)
	return err
}

// isConnRefused reports an ICMP port unreachable surfaced on a connected UDP socket.
func isConnRefused(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && strings.Contains(op.Err.Error(), "refused")
}

// udpTermSessionRef is a carrier session as UDPTermEgress sees it.
type udpTermSessionRef struct {
	id   uint64
	done <-chan struct{}
}

func (s udpTermSessionRef) ID() uint64            { return s.id }
func (s udpTermSessionRef) Done() <-chan struct{} { return s.done }

var udpTermSessionIDs atomic.Uint64

// serveConnectUDPTerm handles a UDP-TERM request (udp_term.go) and reports whether it did: only on a connection
// whose carrier session was granted trm, with that session's authorization; anything else is the decoy's. A
// verified request whose session lacks utm gets 503.
func (h *https3Relay) serveConnectUDPTerm(w http.ResponseWriter, r *http.Request) bool {
	if !IsUDPTermRequest(r) || r.Header.Get(http3.CapsuleProtocolHeader) != ConnectUDPCapsuleValue {
		return false
	}
	destination, ok := ParseUDPTermPath(r.URL.EscapedPath())
	if !ok || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
	if slot == nil {
		return false
	}
	trm := slot.trm.Load()
	if trm == nil {
		return false
	}
	authorization, ok := trm.awaitAuthorization(r.Context())
	if !ok || authorization == "" {
		// As serveConnectTCP: this connection's carrier session was authorized, so 503, never the decoy's.
		refuseConnect(w, http.StatusServiceUnavailable)
		return true
	}
	if !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte(authorization)) {
		return false
	}
	grant := trm.udp.Load()
	if grant == nil {
		refuseConnect(w, http.StatusServiceUnavailable)
		return true
	}
	trm.serveUDP(w, r, w.(http3.HTTPStreamer).HTTPStream(), grant, destination, slot.connection())
	return true
}

// udpTermGrant is a session's UDP-TERM state: its egress and its identity toward it.
type udpTermGrant struct {
	egress UDPTermEgress
	ref    udpTermSessionRef
}

// grantUDP lets the session open UDP-TERM flows through egress, until ctx ends.
func (s *tcpTermSession) grantUDP(egress UDPTermEgress) {
	s.udp.Store(&udpTermGrant{egress: egress, ref: udpTermSessionRef{id: udpTermSessionIDs.Add(1), done: s.ctx.Done()}})
}

// relayFlowIO is a flow's datagram path on the relay: HTTP/3 datagrams, DATAGRAM capsules when one does not fit.
type relayFlowIO struct {
	stream *http3.Stream
	conn   *quic.Conn // the carrier connection (UDPTermFlowPath); nil when unknown
	mu     sync.Mutex // serialises capsule writes
}

func (f *relayFlowIO) DatagramRoom() int                   { return udpTermRoom(f.stream, f.conn) }
func (f *relayFlowIO) RTT() (time.Duration, time.Duration) { return udpTermRTT(f.conn) }
func (f *relayFlowIO) Packets() (uint64, uint64)           { return udpTermPackets(f.conn) }

func (f *relayFlowIO) Send(contextID uint64, payload []byte) error {
	b := AppendUDPTermDatagram(make([]byte, 0, 8+len(payload)), contextID, payload)
	err := f.stream.SendDatagram(b)
	if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); !tooLarge {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err = f.stream.Write(AppendUDPTermCapsule(make([]byte, 0, 16+len(payload)), contextID, payload))
	return err
}

func (f *relayFlowIO) Receive(ctx context.Context) (uint64, []byte, error) {
	for {
		b, err := f.stream.ReceiveDatagram(ctx)
		if err != nil {
			return 0, nil, err
		}
		if id, payload, ok := ParseUDPTermDatagram(b); ok {
			return id, payload, nil
		}
	}
}

// serveUDP opens the flow's socket and forwards both ways until the client ends the request, the flow idles for
// UDPTermIdle, or the session ends. 403: the egress policy; 503: a limit (the device sends the flow through
// WireGuard); 502: the socket could not be opened.
func (s *tcpTermSession) serveUDP(w http.ResponseWriter, r *http.Request, stream *http3.Stream, grant *udpTermGrant,
	destination netip.AddrPort, conn *quic.Conn) {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	stop := context.AfterFunc(r.Context(), cancel)
	defer stop()
	flow, err := grant.egress.Open(ctx, grant.ref, destination)
	if err != nil {
		switch {
		case errors.Is(err, ErrUDPTermPolicy):
			refuseConnect(w, http.StatusForbidden)
		case errors.Is(err, ErrUDPTermLimit):
			refuseConnect(w, http.StatusServiceUnavailable)
		default:
			refuseConnect(w, http.StatusBadGateway)
		}
		return
	}
	defer flow.Close()
	w.Header().Set(http3.CapsuleProtocolHeader, ConnectUDPCapsuleValue)
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		return
	}
	var flowIO UDPTermFlowIO = &relayFlowIO{stream: stream, conn: conn}
	if wrap := UDPTermWrap; wrap != nil {
		flowIO = wrap(flowIO)
	}
	forwardUDPTerm(ctx, cancel, stream, flowIO, flow)
	_ = stream.Close() // FIN
}

// forwardUDPTerm runs a flow's three loops (datagrams and capsules from the client, datagrams from the destination)
// until ctx ends, the client's request ends, or the flow idles for UDPTermIdle.
func forwardUDPTerm(ctx context.Context, cancel context.CancelFunc, stream *http3.Stream, flowIO UDPTermFlowIO,
	flow UDPTermFlow) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	wg.Go(func() { // client datagrams → destination
		defer cancel()
		for {
			id, payload, err := flowIO.Receive(ctx)
			if err != nil {
				return
			}
			if id != 0 {
				continue
			}
			last.Store(time.Now().UnixNano())
			if flow.WriteToDestination(payload) != nil {
				return
			}
		}
	})
	wg.Go(func() { // client capsules → destination; the request's end ends the flow
		defer cancel()
		parser := http3.NewCapsuleParser(stream)
		buf := make([]byte, UDPTermMaxPayload+16)
		for {
			id, payload, err := ReadUDPTermCapsule(parser, buf)
			if err != nil {
				return
			}
			if id != 0 {
				continue
			}
			last.Store(time.Now().UnixNano())
			if flow.WriteToDestination(payload) != nil {
				return
			}
		}
	})
	wg.Go(func() { // destination → client
		defer cancel()
		buf := make([]byte, UDPTermMaxPayload)
		for {
			n, err := flow.ReadFromDestination(buf)
			if err != nil {
				return
			}
			last.Store(time.Now().UnixNano())
			if flowIO.Send(0, buf[:n]) != nil && ctx.Err() != nil {
				return
			}
		}
	})
	idle := time.NewTicker(min(time.Duration(UDPTermIdle.Load())/4, 15*time.Second))
	defer idle.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-idle.C:
			if time.Since(time.Unix(0, last.Load())) >= time.Duration(UDPTermIdle.Load()) {
				cancel()
			}
		}
	}
	stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	_ = flow.Close() // unblocks ReadFromDestination
	wg.Wait()
}
