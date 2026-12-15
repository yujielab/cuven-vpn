package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// TCP-TERM (DECISIONS #7, TCP-TERM.md, 实验性, off by default): in 标准 only, a TCP connection the device opens while
// the HTTPS/3 carrier's relay granted trm is terminated at the client by a gVisor netstack (core/tunnel, DialFirst)
// and carried as one HTTP/3 CONNECT request stream on the carrier's connection; the relay terminates it again and
// dials the destination. Every other packet, and every flow that began before trm was granted, keeps going through
// WireGuard. A terminated connection lives on one carrier connection: a carrier switch resets it.

// Mode is the protection mode the app runs in, as the core needs to know it. Only ModeStandard allows TCP-TERM;
// the zero value is not 标准, so a caller that never sets it gets no termination.
type Mode int32

const (
	ModeUnset        Mode = iota // not given: treated as not 标准
	ModeStandard                 // 标准
	ModeSmart                    // 智能
	ModeHighSecurity             // 高安全
)

// Optimistic open (DESIGN19 page-load latency, SetTCPTermOptimistic; off in the core, the app turns it on by default
// (mobile/flowstart_switch.go); effective only with TCP-TERM):
// openTCP returns as soon as the CONNECT request's headers are sent, without waiting for the relay's answer, so the
// netstack answers the device's SYN at once and the app's first bytes (the ClientHello) follow the request in the same
// flight. The relay buffers them in the stream until its dial succeeds. That saves one client–relay round trip on
// every terminated connection's first byte, the way Hysteria 2 and TUIC open streams. The cost: a refusal arrives
// after the app's handshake, so it is a reset, never a fallback to WireGuard. After a 503 (the relay's limits) the
// opens wait for the answer again for tcpTermOptimisticHold, so a busy relay still gets the WireGuard fallback.
var tcpTermOptimistic atomic.Bool

// SetTCPTermOptimistic turns TCP-TERM's optimistic open on or off for the opens that follow.
func SetTCPTermOptimistic(on bool) { tcpTermOptimistic.Store(on) }

// tcpTermEarlyWindow is SetTCPTermEarlyWindow's switch.
var tcpTermEarlyWindow atomic.Bool

// SetTCPTermEarlyWindow (built in, on by default: builtin.go "early-window") makes an optimistic open raise the
// stream's receive window right after the CONNECT request instead of after the relay's 200: the relay may then send
// more than the initial 64 KiB in the stream's first round trip (a response over 64 KiB otherwise waits one more:
// 80 to 300 ms on the matrix's paths). The connection's window bounds the total as before (quicConnectionWindow),
// so the memory a relay can make the device hold is unchanged. An ordinary open is on a carrier the relay has
// already authorized. A speculative open (tcpterm_speculative.go) is not: its stream, and with the switch its raise,
// leave on a connection whose CONNECT-UDP request is still unanswered, to a server authenticated by its pin but
// not yet shown to hold the relay key; the raise (MAX_STREAM_DATA and MAX_DATA) then leaves before the 200 that
// the CONNECT-UDP stream's own raise waits for (https3.go). It adds nothing a watcher of that flight does not
// already have from the speculative CONNECT beside it. On the wire only the moment those frames leave changes,
// inside 1-RTT packets. Argued from the flow-control arithmetic and covered by tests; no lab figure of its own.
func SetTCPTermEarlyWindow(on bool) { tcpTermEarlyWindow.Store(on) }

// tcpTermOptimisticHold is how long a 503 turns the optimistic open off.
const tcpTermOptimisticHold = 30 * time.Second

// tcpTermCarrierWait: with the optimistic open on, a SYN that arrives while no carrier is installed (a reconnect, a
// 快速恢复连接 dial still completing its handshake) after a carrier of this tunnel granted trm is still terminated, and
// its open waits up to this long for a granting carrier (never 0-RTT: granted() requires the completed handshake),
// instead of pinning the connection to WireGuard for its whole life. Over WireGuard it would wait for the carrier
// just as long; if none grants trm in time, the SYN falls back to WireGuard as before.
const tcpTermCarrierWait = 2 * time.Second

// tcpTermLinger keeps a terminated flow's routing after its stream ends, so its last packets (FIN, ACK, a late
// retransmission) still reach the netstack and are answered there; a fallback flow's routing lasts as long, so the
// device's retransmitted SYN does not loop back into the netstack.
const tcpTermLinger = 2 * time.Minute

type tcpTermKey struct{ src, dst netip.AddrPort }

type tcpTermFlow struct {
	syn      []byte // the device's SYN, re-injected into WireGuard on a 503
	fallback bool   // the relay sent it back to WireGuard
	open     bool   // its CONNECT stream is open: the flow never expires (R1)
	until    time.Time
}

// tcpTerm is a tunnel's TCP-TERM state. A nil tcpTerm never terminates anything.
type tcpTerm struct {
	mgr      *carrierManager
	tun      *memoryTUN
	relayKey []byte
	mtu      int
	standard atomic.Bool  // the effective mode is 标准: trm is asked for and new SYNs are split
	busyAt   atomic.Int64 // when the relay last answered 503 (unix nanoseconds), for the optimistic open
	pumped   atomic.Int64 // when the netstack's pump last forwarded a packet to the device (unix nanoseconds)
	granting atomic.Bool  // a carrier of this tunnel granted trm (tcpTermCarrierWait)
	// hint is Config.RelayGrantedSpeculative; spec is the speculative first flight's connection until the tunnel's
	// first carrier is installed (tcpterm_speculative.go); firstDone ends speculation for the tunnel's life.
	hint      bool
	spec      atomic.Pointer[termSpec]
	firstDone atomic.Bool
	// udp is Config.UDPTermination (UDP-TERM, udpterm.go); udpState is its routing, guarded by mu.
	udp      bool
	udpState udpTermState
	// dup is Config.FlowDuplication: with it (or EnableFlowDuplicationByDefault), a CONNECT stream's first
	// cuventransport.TCPTermRepeat bytes are sent once more after the flow-start copy's spacing (quic-go patch 38).
	dup bool

	mu    sync.Mutex
	stack *tunnel.Tunnel // the netstack, created on the first terminated SYN
	flows map[tcpTermKey]*tcpTermFlow
	stop  context.CancelFunc
	now   func() time.Time
	// after schedules a flow's deletion at its linger's end (time.AfterFunc; tests replace it), so a finished
	// flow's destination is not kept until a later SYN sweeps it (batch 15 review).
	after func(time.Duration, func()) *time.Timer
}

func newTCPTerm(cfg Config, mgr *carrierManager, tun *memoryTUN, relayKey []byte, mtu int) *tcpTerm {
	if !cfg.TCPTermination {
		return nil
	}
	t := &tcpTerm{mgr: mgr, tun: tun, relayKey: slices.Clone(relayKey), mtu: mtu, flows: map[tcpTermKey]*tcpTermFlow{},
		now: time.Now, after: time.AfterFunc}
	t.standard.Store(cfg.Mode == ModeStandard)
	t.hint = cfg.RelayGrantedSpeculative
	t.udp = cfg.UDPTermination
	t.dup = cfg.FlowDuplication
	return t
}

// features adds trm to an HTTPS/3 carrier's client features while TCP-TERM is wanted.
func (t *tcpTerm) features(f cuventransport.ClientFeatures) cuventransport.ClientFeatures {
	if t.wanted() {
		f.Bits = f.Bits.With(cuventransport.NegTrm)
		if tcpTermSpeculative.Load() {
			f.Bits = f.Bits.With(cuventransport.NegSpc) // tcpterm_speculative.go
		}
		if t.udpWanted() {
			f.Bits = f.Bits.With(cuventransport.NegUtm) // udpterm.go
			// Built in with UDP-TERM (builtin.go): asked unless the lab turns "udp-fec" off; CUVEN_R18_UDPFEC=1 or
			// "always" still asks for it.
			if cuventransport.UDPTermFECOn() || !BuiltinOff("udp-fec") {
				f.Bits = f.Bits.With(cuventransport.NegUfec) // UDP-TERM loss repair (cuventransport/udpterm_fec.go)
			}
		}
	}
	return f
}

// wanted reports whether HTTPS/3 carriers ask the relay for trm now (the core-side mode gate, R1 item 4).
func (t *tcpTerm) wanted() bool { return t != nil && t.standard.Load() }

// setMode applies a mode change. Leaving 标准 stops splitting new SYNs at once and resets every terminated
// connection (the netstack closes); entering it splits SYNs again once a carrier's relay grants trm.
func (t *tcpTerm) setMode(m Mode) {
	if t == nil {
		return
	}
	if t.standard.Swap(m == ModeStandard) && m != ModeStandard {
		t.reset()
		// Never outside 标准: the current carrier leaves TCP-TERM's loss-tolerant controller.
		if ac := t.mgr.current.Load(); ac != nil {
			if c, ok := ac.conn.(*https3Carrier); ok {
				crash.Go("wg/tcpterm:106 c.dropTCPTermCCRetrying", func() { c.dropTCPTermCCRetrying() })
			}
		}
	}
}

// reset closes the netstack (resetting its connections) and forgets every flow.
func (t *tcpTerm) reset() {
	if t == nil {
		return
	}
	// Refused speculative streams first, and their flows' resets delivered, before the pump stops.
	t.refuseSpeculation()
	t.mu.Lock()
	stack, stop := t.stack, t.stop
	t.stack, t.stop = nil, nil
	clear(t.flows)
	clear(t.udpState.flows)
	clear(t.udpState.seen)
	t.mu.Unlock()
	if stop != nil {
		stop()
	}
	if stack != nil {
		_ = stack.Close()
	}
}

// granted returns the current carrier when it is an HTTPS/3 carrier whose relay granted trm and whose handshake
// completed (never 0-RTT data), else nil.
func (t *tcpTerm) granted() *https3Carrier {
	ac := t.mgr.current.Load()
	if ac == nil {
		return nil
	}
	c, ok := ac.conn.(*https3Carrier)
	if !ok || !c.relayFeatures().Granted(cuventransport.NegTrm) || !handshakeComplete(c) || c.trmRefused.Load() {
		return nil
	}
	return c
}

// mayTerminate reports whether a new SYN may go to the netstack: a granting carrier is current, or none is installed
// yet after one granted trm and the optimistic open is on (tcpTermCarrierWait).
func (t *tcpTerm) mayTerminate() bool {
	if t.granted() != nil {
		t.granting.Store(true)
		return true
	}
	if t.speculating() != nil {
		return true
	}
	return tcpTermOptimistic.Load() && t.granting.Load() && t.mgr.current.Load() == nil
}

// awaitGranted returns the granting carrier, waiting up to tcpTermCarrierWait while none is installed.
func (t *tcpTerm) awaitGranted(ctx context.Context) *https3Carrier {
	deadline := time.Now().Add(tcpTermCarrierWait)
	for {
		if c := t.granted(); c != nil {
			return c
		}
		if !tcpTermOptimistic.Load() || t.mgr.current.Load() != nil || !time.Now().Before(deadline) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// route takes a packet the device sent. It reports whether TCP-TERM took it (the netstack's); false sends it
// through WireGuard as before.
func (t *tcpTerm) route(packet []byte) bool {
	if t == nil {
		return false
	}
	key, syn, ok := parseTCP(packet)
	if !ok {
		return t.udp && t.routeUDP(packet) // UDP-TERM (udpterm.go)
	}
	now := t.now()
	t.mu.Lock()
	flow := t.flows[key]
	if flow != nil && flow.fallback {
		t.mu.Unlock()
		return false
	}
	if flow != nil || syn {
		t.wakeForFlow() // term_activity.go: a new connection, or a packet of a terminated one, ends a hibernation
	}
	if flow == nil {
		// Only a new connection's first SYN, to an eligible destination, while 标准 and a granting carrier.
		if !syn || key.dst.Port() == 53 || !t.standard.Load() || !t.mayTerminate() {
			t.mu.Unlock()
			return false
		}
		t.sweep(now)
		flow = &tcpTermFlow{syn: slices.Clone(packet), until: now.Add(tcpTermLinger)}
		t.flows[key] = flow
		t.expireLocked(key, flow)
	}
	stack, err := t.stackLocked()
	t.mu.Unlock()
	if err != nil {
		return false
	}
	_ = stack.WritePacket(packet)
	return true
}

// sweep forgets flows past their linger (t.mu held). A flow whose stream is open never expires, however long it
// lives; its linger starts when the stream ends (R1).
func (t *tcpTerm) sweep(now time.Time) {
	for key, flow := range t.flows {
		if !flow.open && now.After(flow.until) {
			delete(t.flows, key)
		}
	}
}

// stackLocked returns the netstack, creating it and its output pump on first use (t.mu held).
func (t *tcpTerm) stackLocked() (*tunnel.Tunnel, error) {
	if t.stack != nil {
		return t.stack, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	relay := tunnel.Relay{
		OpenTCP: t.openTCP,
		OpenUDP: func() (tunnel.UDPSession, error) { return nil, errors.New("TCP-TERM carries TCP only") },
	}
	if t.udp {
		relay.OpenUDPFlow = t.openUDPFlow // UDP-TERM (udpterm.go)
	}
	stack, err := tunnel.OpenRelay(ctx, relay, tunnel.Options{MTU: uint32(t.mtu), DialFirst: true})
	if err != nil {
		stop()
		return nil, err
	}
	t.stack, t.stop = stack, stop
	go func() {
		defer crash.Guard("wg/tcpterm:206")
		// The netstack's packets go to the device beside WireGuard's.
		for {
			packet, err := stack.ReadPacket(ctx)
			if err != nil {
				return
			}
			t.pumped.Store(time.Now().UnixNano())
			select {
			case t.tun.egress <- packet:
			case <-t.tun.done:
				return
			default: // a full queue drops, as memoryTUN.Write does
			}
		}
	}()
	return stack, nil
}

// errTCPTermRefused is the relay's refusal of a CONNECT stream that resets the device's connection (403: the egress
// policy; 502: the destination did not answer; anything else unexpected).
var errTCPTermRefused = errors.New("wg: TCP-TERM stream refused")

// openTCP is the netstack's OpenTCP: one CONNECT request stream on the granting carrier. A 503 (the relay's limits),
// or no granting carrier any more, re-injects the device's SYN into WireGuard (tunnel.ErrFallback: no reset).
func (t *tcpTerm) openTCP(ctx context.Context, address string) (net.Conn, error) {
	source, _ := tunnel.FlowSource(ctx)
	destination, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	key := tcpTermKey{source, destination}
	// The speculative first flight (tcpterm_speculative.go): no carrier is installed yet, and the stream leaves on
	// the connection whose CONNECT-UDP request is still unanswered.
	var c *https3Carrier
	spec := t.speculating()
	if spec == nil {
		c = t.awaitGranted(ctx)
	}
	if (c == nil && spec == nil) || !t.standard.Load() {
		return nil, t.fallback(key)
	}
	var (
		client        *http3.ClientConn
		connection    *quic.Conn
		authorization string
		refuse        func()
	)
	header := http.Header{}
	if spec != nil {
		client, connection, authorization, refuse = spec.client, spec.conn, spec.authorization, func() { spec.refuse() }
		header.Set(cuventransport.SpeculativeHeader, spec.path)
	} else {
		if authorization, err = c.sideAuthorization(t.relayKey); err != nil {
			return nil, err
		}
		client, connection, refuse = c.client, c.conn, func() { c.trmRefused.Store(true) }
	}
	header.Set("Authorization", authorization)
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return nil, t.fallback(key)
	}
	if n := cuventransport.TCPTermRepeat.Load(); n > 0 && spec == nil && (t.dup || flowDupOn.Load()) {
		// LOSSY-E's flow-start copy for a TCP-TERM flow: the request and the app's first bytes, a warm connect's
		// whole upward flight, leave twice. Not on the speculative opening, whose shape is the stealth cell's.
		stream.SetRepeat(int(n), cuventransport.FlowDupSpacing, cuventransport.TCPTermRepeatBusy)
		stream.SetRepeatCopies(int(cuventransport.TCPTermRepeatCopies.Load()))
	}
	send := func() error {
		return stream.SendRequestHeader((&http.Request{
			Method: http.MethodConnect,
			Host:   address,
			URL:    &url.URL{Host: address},
			Header: header,
		}).WithContext(ctx))
	}
	// A speculative stream opened before the flight's second datagram has left waits for it (flight_slot.go): its
	// HEADERS are queued, and they and its window raise leave with the device's first bytes or in the GET's slot.
	var slot *flightSlot
	waiting := false
	if spec != nil && specShape.Load() {
		slot = spec.slot
		waiting, err = slot.open(stream, tcpTermEarlyWindow.Load(), send)
	}
	if !waiting {
		err = send()
	}
	if err != nil {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, t.fallback(key)
	}
	t.mgr.noteTermSend() // outage_recover.go: the request waits for the relay's answer (term-watch; built in)
	if spec != nil || tcpTermOptimistic.Load() && time.Duration(t.now().UnixNano()-t.busyAt.Load()) > tcpTermOptimisticHold {
		t.opened(key)
		if tcpTermEarlyWindow.Load() && !waiting { // a waiting stream's raise is the slot's to issue
			stream.RaiseReceiveWindow(quicStreamWindow, quicConnectionWindow)
		}
		conn := newTermConn(stream, connection, func() { t.linger(key) })
		if waiting {
			conn.first = slot.take
		}
		conn.sent = t.mgr.noteTermSend
		conn.active = t.streamActive()
		conn.inner = t.innerActive()
		if spec != nil && !spec.track(stream) {
			// Refused between the check and the open: the flow is reset like the other speculative ones.
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		}
		conn.await = func() error {
			response, err := stream.ReadResponse()
			if spec != nil {
				spec.untrack(stream)
			}
			if err != nil {
				return err
			}
			switch response.StatusCode {
			case http.StatusOK:
				stream.RaiseReceiveWindow(quicStreamWindow, quicConnectionWindow)
				return nil
			case http.StatusServiceUnavailable:
				t.busyAt.Store(t.now().UnixNano())
			case http.StatusForbidden, http.StatusBadGateway:
				// The relay's own answers about this destination (egress policy, the destination refused).
			default:
				// Not an answer TCP-TERM gives (the decoy's: the relay does not know this session's streams). This
				// flow is lost (its SYN was answered), but the carrier's later flows go through WireGuard.
				refuse()
			}
			return fmt.Errorf("%w: %d", errTCPTermRefused, response.StatusCode)
		}
		return conn, nil
	}
	response, err := stream.ReadResponse()
	if err != nil {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, err
	}
	switch response.StatusCode {
	case http.StatusOK:
		// The download direction never waits on receive-window auto-tuning (the persona's small start), as the
		// CONNECT-UDP stream (patch 22): a window stuck near its start caps a stream at a few Mbit/s.
		stream.RaiseReceiveWindow(quicStreamWindow, quicConnectionWindow)
		t.opened(key)
		conn := newTermConn(stream, connection, func() { t.linger(key) })
		conn.sent = t.mgr.noteTermSend
		conn.active = t.streamActive()
		conn.inner = t.innerActive()
		return conn, nil
	case http.StatusServiceUnavailable:
		t.busyAt.Store(t.now().UnixNano())
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
		return nil, t.fallback(key)
	case http.StatusForbidden, http.StatusBadGateway:
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
		return nil, fmt.Errorf("%w: %d", errTCPTermRefused, response.StatusCode)
	default:
		// Not an answer TCP-TERM gives (the decoy's): this flow and the carrier's later ones go through WireGuard.
		c.trmRefused.Store(true)
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeNoError))
		return nil, t.fallback(key)
	}
}

// fallback sends key's flow through WireGuard: its SYN is re-injected there and its packets stop going to the
// netstack. It returns tunnel.ErrFallback.
func (t *tcpTerm) fallback(key tcpTermKey) error {
	t.mu.Lock()
	flow := t.flows[key]
	var syn []byte
	if flow != nil {
		syn, flow.syn, flow.fallback, flow.open = flow.syn, nil, true, false
		flow.until = t.now().Add(tcpTermLinger)
		t.expireLocked(key, flow)
	}
	t.mu.Unlock()
	if syn != nil {
		_ = t.tun.inject(syn)
	}
	return tunnel.ErrFallback
}

// opened marks key's flow as carried by an open stream: it no longer expires.
func (t *tcpTerm) opened(key tcpTermKey) {
	t.mu.Lock()
	if flow := t.flows[key]; flow != nil {
		flow.syn, flow.open = nil, true
	}
	t.mu.Unlock()
}

// linger keeps a finished flow's routing for tcpTermLinger after its stream ended, then forgets it.
func (t *tcpTerm) linger(key tcpTermKey) {
	t.mu.Lock()
	if flow := t.flows[key]; flow != nil {
		flow.syn, flow.open, flow.until = nil, false, t.now().Add(tcpTermLinger)
		t.expireLocked(key, flow)
	}
	t.mu.Unlock()
}

// expireLocked deletes key's flow at the end of its linger, unless its stream opened meanwhile or a later event
// moved its end (t.mu held).
func (t *tcpTerm) expireLocked(key tcpTermKey, flow *tcpTermFlow) {
	t.after(flow.until.Sub(t.now()), func() {
		t.mu.Lock()
		if t.flows[key] == flow && !flow.open && !t.now().Before(flow.until) {
			delete(t.flows, key)
		}
		t.mu.Unlock()
	})
}

// parseTCP returns a TCP packet's 4-tuple (source, destination) and whether it is a connection's first SYN (SYN
// without ACK). IPv6 packets with extension headers are not parsed (they keep going through WireGuard).
func parseTCP(packet []byte) (tcpTermKey, bool, bool) {
	var src, dst netip.Addr
	var segment []byte
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		ihl := int(packet[0]&0x0f) * 4
		if packet[9] != 6 || ihl < 20 || len(packet) < ihl+20 || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return tcpTermKey{}, false, false // not TCP, or a fragment
		}
		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		segment = packet[ihl:]
	case len(packet) >= 60 && packet[0]>>4 == 6:
		if packet[6] != 6 {
			return tcpTermKey{}, false, false
		}
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		segment = packet[40:]
	default:
		return tcpTermKey{}, false, false
	}
	key := tcpTermKey{
		src: netip.AddrPortFrom(src, binary.BigEndian.Uint16(segment[0:2])),
		dst: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(segment[2:4])),
	}
	flags := segment[13]
	return key, flags&0x02 != 0 && flags&0x10 == 0, true
}

// termConn is a CONNECT stream as the netstack's net.Conn: CloseWrite sends FIN; Close resets the halves that did
// not end cleanly (RST_STREAM / STOP_SENDING), so an aborted connection reaches the relay as a reset. It also ends
// when its carrier connection does.
type termConn struct {
	stream *http3.RequestStream
	// conn is the QUIC connection the stream rides: an installed carrier's, or the speculative first flight's.
	conn        *quic.Conn
	done        func()
	once        sync.Once
	wroteFIN    atomic.Bool
	readEOF     atomic.Bool
	stopCarrier func() bool
	// await, set by the optimistic open, reads the relay's answer before the first Read: an error (a refusal) fails
	// every Read, and the netstack resets the device's connection.
	await     func() error
	awaitOnce sync.Once
	awaitErr  error
	// first, when set, runs once before the first write: a stream waiting for the flight's slot takes it
	// (flight_slot.go).
	first     func()
	firstOnce sync.Once
	// sent, when set, is told of each write towards the relay (outage_recover.go: term-watch).
	sent func()
	// active, when set, is told of every read and write (the throttle controller's arming, throttle_fast.go).
	active func()
	// inner, when set, is told of payload read or written (term_activity.go: the tunnel is not idle).
	inner func()
}

func newTermConn(stream *http3.RequestStream, connection *quic.Conn, done func()) *termConn {
	conn := &termConn{stream: stream, conn: connection, done: done}
	conn.stopCarrier = context.AfterFunc(connection.Context(), func() { _ = conn.Close() })
	return conn
}

func (c *termConn) Read(b []byte) (int, error) {
	if c.await != nil {
		c.awaitOnce.Do(func() { c.awaitErr = c.await() })
		if c.awaitErr != nil {
			return 0, c.awaitErr
		}
	}
	if c.active != nil {
		c.active() // throttle_fast.go: a download arms the throttle controller's window
	}
	n, err := c.stream.Read(b)
	if errors.Is(err, io.EOF) {
		c.readEOF.Store(true)
	}
	if n > 0 && c.inner != nil {
		c.inner()
	}
	return n, err
}

func (c *termConn) Write(b []byte) (int, error) {
	if c.sent != nil {
		c.sent() // outage_recover.go: term-watch
	}
	if c.active != nil {
		c.active() // throttle_fast.go
	}
	if len(b) > 0 && c.inner != nil {
		c.inner()
	}
	if c.first != nil {
		c.firstOnce.Do(c.first)
	}
	return c.stream.Write(b)
}

func (c *termConn) CloseWrite() error {
	c.wroteFIN.Store(true)
	return c.stream.Close()
}

func (c *termConn) Close() error {
	c.once.Do(func() {
		c.stopCarrier()
		if !c.wroteFIN.Load() {
			c.stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		}
		if !c.readEOF.Load() {
			c.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		}
		c.done()
	})
	return nil
}

func (c *termConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *termConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *termConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *termConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *termConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
