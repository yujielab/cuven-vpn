package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// UDP-TERM (docs/design/UDP-TERM.md; 实验性, off by default): in 标准 with TCP-TERM, a UDP flow the device starts
// while the HTTPS/3 carrier's relay granted utm is terminated by TCP-TERM's netstack and carried as one RFC 9298
// CONNECT-UDP request on the carrier's connection: HTTP/3 datagrams (context ID 0), DATAGRAM capsules when one does
// not fit or before the relay's 200. DNS (port 53), ICMP and every flow seen on a working WireGuard path keep going
// through WireGuard. A terminated flow lives on one carrier connection; the app's next packet after it ends opens a
// new flow (QUIC apps migrate, as after a NAT rebinding).

// UDPTermEnv is the lab's switch for Config.UDPTermination (the final row's env:CUVEN_R18_UDPTERM=1); the mobile
// engine reads it.
const UDPTermEnv = "CUVEN_R18_UDPTERM"

// UDPTermFromEnv reports the lab switch.
func UDPTermFromEnv() bool { return os.Getenv(UDPTermEnv) == "1" }

// UDPTermWrap, nil by default, wraps a terminated flow's datagram path on the client (session C: FEC). An
// implementation may send on its own context IDs (the client's are even, RFC 9298 §4) and must pass context 0
// through.
var UDPTermWrap func(flow cuventransport.UDPTermFlowIO) cuventransport.UDPTermFlowIO

const (
	// udpTermWireGuardMemory: a UDP 4-tuple sent through a working WireGuard path (a carrier installed that does not
	// grant utm) stays in WireGuard while it was seen within this long, so it does not change its source port in the
	// middle of its life.
	udpTermWireGuardMemory = 60 * time.Second
	// udpTermWireGuardFlows bounds that memory.
	udpTermWireGuardFlows = 4096
	// udpTermFallbackLinger keeps a fallen-back flow in WireGuard after its last packet.
	udpTermFallbackLinger = 2 * time.Minute
	// udpTermQueue bounds a flow's received payloads waiting for the netstack.
	udpTermQueue = 128
)

type udpTermFlow struct {
	fallback bool      // the relay answered 503 (or the netstack never opened it): WireGuard for the flow's life
	until    time.Time // a fallback flow's end
	opened   bool      // the netstack opened its session (openUDPFlow)
	created  time.Time
}

// udpTermOpenWait: a flow the netstack has not opened this long after its first packet (a malformed packet it
// dropped, a full flow pool) goes through WireGuard instead, rather than to a netstack that drops it.
const udpTermOpenWait = 5 * time.Second

// udpTermState is tcpTerm's UDP half; its maps are guarded by tcpTerm.mu.
type udpTermState struct {
	flows map[tcpTermKey]*udpTermFlow // terminated (or fallen-back) flows
	seen  map[tcpTermKey]time.Time    // flows sent through a working WireGuard path
}

// udpWanted reports whether HTTPS/3 carriers ask the relay for utm now.
func (t *tcpTerm) udpWanted() bool { return t != nil && t.udp && t.standard.Load() }

// grantedUDP returns the current carrier when it granted trm and utm and its handshake completed, else nil.
func (t *tcpTerm) grantedUDP() *https3Carrier {
	c := t.granted()
	if c == nil || !c.relayFeatures().Granted(cuventransport.NegUtm) || c.utmRefused.Load() {
		return nil
	}
	return c
}

// parseUDP returns a UDP packet's 4-tuple; false for anything else (fragments, IPv6 extension headers).
func parseUDP(packet []byte) (tcpTermKey, bool) {
	var src, dst netip.Addr
	var segment []byte
	switch {
	case len(packet) >= 28 && packet[0]>>4 == 4:
		ihl := int(packet[0]&0x0f) * 4
		if packet[9] != 17 || ihl < 20 || len(packet) < ihl+8 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return tcpTermKey{}, false
		}
		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		segment = packet[ihl:]
	case len(packet) >= 48 && packet[0]>>4 == 6:
		if packet[6] != 17 {
			return tcpTermKey{}, false
		}
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		segment = packet[40:]
	default:
		return tcpTermKey{}, false
	}
	return tcpTermKey{
		src: netip.AddrPortFrom(src, binary.BigEndian.Uint16(segment[0:2])),
		dst: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(segment[2:4])),
	}, true
}

// routeUDP takes a UDP packet the device sent; it reports whether UDP-TERM took it (the netstack's).
func (t *tcpTerm) routeUDP(packet []byte) bool {
	key, ok := parseUDP(packet)
	if !ok || key.dst.Port() == 53 || key.dst.Port() == 0 {
		return false
	}
	now := t.now()
	t.mu.Lock()
	if t.udpState.flows == nil {
		t.udpState.flows, t.udpState.seen = map[tcpTermKey]*udpTermFlow{}, map[tcpTermKey]time.Time{}
	}
	flow := t.udpState.flows[key]
	if flow != nil && !flow.fallback && !flow.opened && now.Sub(flow.created) >= udpTermOpenWait {
		flow.fallback, flow.until = true, now.Add(udpTermFallbackLinger)
	}
	if flow != nil && flow.fallback {
		if now.After(flow.until) {
			delete(t.udpState.flows, key)
		} else {
			flow.until = now.Add(udpTermFallbackLinger)
		}
		t.mu.Unlock()
		return false
	}
	t.wakeForFlow() // term_activity.go: a new flow, or a packet of a terminated one, ends a hibernation
	if flow == nil {
		granted := t.standard.Load() && t.grantedUDP() != nil
		if !granted {
			if ac := t.mgr.current.Load(); ac != nil {
				t.rememberWireGuardLocked(key, now) // a working WireGuard path carries it
			}
			t.mu.Unlock()
			return false
		}
		if at, ok := t.udpState.seen[key]; ok && now.Sub(at) < udpTermWireGuardMemory {
			t.udpState.seen[key] = now
			t.mu.Unlock()
			return false
		}
		delete(t.udpState.seen, key)
		flow = &udpTermFlow{created: now}
		t.udpState.flows[key] = flow
	}
	stack, err := t.stackLocked()
	t.mu.Unlock()
	if err != nil {
		return false
	}
	_ = stack.WritePacket(packet)
	return true
}

// rememberWireGuardLocked records key as sent through WireGuard (t.mu held), within udpTermWireGuardFlows.
func (t *tcpTerm) rememberWireGuardLocked(key tcpTermKey, now time.Time) {
	seen := t.udpState.seen
	if _, ok := seen[key]; !ok && len(seen) >= udpTermWireGuardFlows {
		for k, at := range seen {
			if now.Sub(at) >= udpTermWireGuardMemory {
				delete(seen, k)
			}
		}
		if len(seen) >= udpTermWireGuardFlows {
			return
		}
	}
	seen[key] = now
}

// endUDP forgets a terminated flow's routing, so the app's next packet opens a new flow; a fallen-back flow keeps
// its WireGuard routing.
func (t *tcpTerm) endUDP(key tcpTermKey) {
	t.mu.Lock()
	if flow := t.udpState.flows[key]; flow != nil && !flow.fallback {
		delete(t.udpState.flows, key)
	}
	t.mu.Unlock()
}

// fallbackUDP sends key's flow through WireGuard from now on.
func (t *tcpTerm) fallbackUDP(key tcpTermKey) {
	t.mu.Lock()
	if flow := t.udpState.flows[key]; flow != nil {
		flow.fallback, flow.until = true, t.now().Add(udpTermFallbackLinger)
	}
	t.mu.Unlock()
}

var errUDPTermRefused = errors.New("wg: UDP-TERM flow refused")

// openUDPFlow is the netstack's OpenUDPFlow: one CONNECT-UDP request on the granting carrier.
func (t *tcpTerm) openUDPFlow(ctx context.Context, source, destination netip.AddrPort) (tunnel.UDPSession, error) {
	key := tcpTermKey{source, destination}
	t.mu.Lock()
	if flow := t.udpState.flows[key]; flow != nil {
		flow.opened = true
	}
	t.mu.Unlock()
	c := t.grantedUDP()
	if c == nil || !t.standard.Load() {
		t.fallbackUDP(key)
		return nil, tunnel.ErrFallback
	}
	authorization, err := c.sideAuthorization(t.relayKey)
	if err != nil {
		t.fallbackUDP(key)
		return nil, err
	}
	stream, err := c.client.OpenRequestStream(ctx)
	if err != nil {
		t.fallbackUDP(key)
		return nil, tunnel.ErrFallback
	}
	request := (&http.Request{
		Method: http.MethodConnect,
		Proto:  cuventransport.ConnectUDPProtocol,
		Host:   c.authority,
		URL:    &url.URL{Scheme: "https", Host: c.authority, Path: cuventransport.UDPTermPath(destination)},
		Header: http.Header{
			http3.CapsuleProtocolHeader: {cuventransport.ConnectUDPCapsuleValue},
			"Authorization":             {authorization},
			"User-Agent":                {""},
		},
	}).WithContext(ctx)
	if err := stream.SendRequestHeader(request); err != nil {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		t.fallbackUDP(key)
		return nil, tunnel.ErrFallback
	}
	max := t.mtu - 28
	if destination.Addr().Is6() {
		max = t.mtu - 48
	}
	s := &udpTermSession{
		term: t, key: key, carrier: c, stream: stream, max: max, target: destination.String(),
		in: make(chan []byte, udpTermQueue), done: make(chan struct{}),
	}
	s.io = cuventransport.UDPTermFlowIO(s)
	if c.relayFeatures().Granted(cuventransport.NegUfec) {
		s.io = cuventransport.UDPTermFECClientWrap(s.io) // UDP-TERM loss repair (session C)
	}
	if wrap := UDPTermWrap; wrap != nil {
		s.io = wrap(s.io)
	}
	s.stopCarrier = context.AfterFunc(c.conn.Context(), func() { _ = s.Close() })
	crash.Go("wg/udpterm s.await", s.await)
	crash.Go("wg/udpterm s.readDatagrams", s.readDatagrams)
	return udpTermNetstack{s}, nil
}

// udpTermSession is one terminated flow as the netstack's UDPSession.
type udpTermSession struct {
	term    *tcpTerm
	key     tcpTermKey
	carrier *https3Carrier
	stream  *http3.RequestStream
	io      cuventransport.UDPTermFlowIO
	max     int    // the largest downstream payload the device's TUN takes
	target  string // destination as the netstack names it
	ready   atomic.Bool
	writeMu sync.Mutex // serialises capsule writes
	in      chan []byte
	done    chan struct{}
	once    sync.Once
	// stopCarrier stops the close at the carrier connection's end.
	stopCarrier func() bool
}

// await reads the relay's answer, then the flow's capsules until the stream ends. 200 switches sends to datagrams;
// 503 sends the flow through WireGuard; an answer UDP-TERM never gives (the decoy's) stops UDP-TERM on the carrier.
func (s *udpTermSession) await() {
	defer s.Close()
	response, err := s.stream.ReadResponse()
	if err != nil {
		return
	}
	switch response.StatusCode {
	case http.StatusOK:
		s.ready.Store(true)
	case http.StatusServiceUnavailable:
		s.term.fallbackUDP(s.key)
		return
	case http.StatusForbidden, http.StatusBadGateway:
		return
	default:
		s.carrier.utmRefused.Store(true)
		s.term.fallbackUDP(s.key)
		return
	}
	parser := http3.NewCapsuleParser(s.stream)
	buf := make([]byte, cuventransport.UDPTermMaxPayload+16)
	for {
		id, payload, err := cuventransport.ReadUDPTermCapsule(parser, buf)
		if err != nil {
			return
		}
		if id == 0 {
			s.deliver(append([]byte(nil), payload...))
		}
	}
}

// readDatagrams hands the flow's datagrams to Receive.
func (s *udpTermSession) readDatagrams() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	for {
		id, payload, err := s.io.Receive(ctx)
		if err != nil {
			_ = s.Close()
			return
		}
		if id == 0 {
			s.deliver(payload)
		}
	}
}

// deliver queues a payload for the netstack; payloads larger than the device's TUN takes are dropped (the netstack
// would fragment them, and an app's PMTUD probe would succeed falsely), as is anything past a full queue.
func (s *udpTermSession) deliver(payload []byte) {
	if len(payload) > s.max {
		return
	}
	s.term.noteInner() // term_activity.go: a received datagram is inner activity
	select {
	case s.in <- payload:
	case <-s.done:
	default:
	}
}

// Send implements UDPTermFlowIO: a datagram once the relay answered, else (and when one does not fit) a capsule.
func (s *udpTermSession) Send(contextID uint64, payload []byte) error {
	if s.ready.Load() {
		b := cuventransport.AppendUDPTermDatagram(make([]byte, 0, 8+len(payload)), contextID, payload)
		err := s.stream.SendDatagram(b)
		if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); !tooLarge {
			return err
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.stream.Write(cuventransport.AppendUDPTermCapsule(make([]byte, 0, 16+len(payload)), contextID, payload))
	return err
}

// Receive implements UDPTermFlowIO on the HTTP/3 datagrams of the flow's request stream.
func (s *udpTermSession) Receive(ctx context.Context) (uint64, []byte, error) {
	for {
		b, err := s.stream.ReceiveDatagram(ctx)
		if err != nil {
			return 0, nil, err
		}
		if id, payload, ok := cuventransport.ParseUDPTermDatagram(b); ok {
			return id, payload, nil
		}
	}
}

// sendPayload is the netstack's Send (tunnel.UDPSession): the destination is the flow's own.
func (s *udpTermSession) sendPayload(payload []byte) error {
	select {
	case <-s.done:
		return errUDPTermClosed
	default:
	}
	s.term.noteInner() // term_activity.go: a sent datagram is inner activity
	return s.io.Send(0, payload)
}

var errUDPTermClosed = errors.New("wg: UDP-TERM flow closed")

// udpTermNetstack adapts a session to tunnel.UDPSession.
type udpTermNetstack struct{ *udpTermSession }

func (n udpTermNetstack) Send(payload []byte, _ string) error { return n.sendPayload(payload) }

func (n udpTermNetstack) Receive(ctx context.Context) ([]byte, string, error) {
	select {
	case payload := <-n.in:
		return payload, n.target, nil
	case <-n.done:
		return nil, "", errUDPTermClosed
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

func (n udpTermNetstack) Close() error { return n.udpTermSession.Close() }

// Close ends the flow: FIN when the relay answered, else a reset; the flow's routing is forgotten.
func (s *udpTermSession) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.stopCarrier()
		s.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		if s.ready.Load() {
			s.writeMu.Lock()
			_ = s.stream.Close()
			s.writeMu.Unlock()
		} else {
			s.stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		}
		s.term.endUDP(s.key)
	})
	return nil
}

// DatagramRoom, RTT and Packets make the session a cuventransport.UDPTermFlowPath for UDPTermWrap (session C).
func (s *udpTermSession) DatagramRoom() int {
	return cuventransport.UDPTermRoom(s.stream, s.carrier.conn)
}
func (s *udpTermSession) RTT() (time.Duration, time.Duration) {
	return cuventransport.UDPTermRTT(s.carrier.conn)
}
func (s *udpTermSession) Packets() (uint64, uint64) {
	return cuventransport.UDPTermPackets(s.carrier.conn)
}
