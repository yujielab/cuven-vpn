package wg

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The speculative first flight (r18 cold connect, built in, on by default: builtin.go; SetSpeculativeFirstFlight).
//
// A cold connect spends three round trips before the first byte of the device's first TCP connection: the QUIC
// handshake; the CONNECT-UDP request with the probe and the WireGuard initiation; and that connection's TCP-TERM
// CONNECT stream. With the switch on, in 标准 with TCP-TERM, on the HTTPS/3 carrier, to a relay the app says granted
// spc last time (Config.RelayGrantedSpeculative), the last two share a flight:
//
//   - Open returns once the first HTTPS/3 connection has completed its handshake (certificate or pin verified, the
//     relay's SETTINGS seen) and written its CONNECT-UDP request; authorization, the first carrier's install, the
//     WireGuard handshake and the supervisors finish in the background (openWith). Until then the tunnel is in the
//     state it is in during any reconnect: no carrier, WireGuard stages what the device sends, nothing leaves
//     outside the tunnel. A failure of the background part closes the tunnel exactly as a later failure does.
//   - A SYN that arrives meanwhile is terminated, and its CONNECT stream opens on that same connection with the
//     same exporter-bound bearer, plus SpeculativeHeader so the relay can tell which key the stream belongs to before
//     its CONNECT-UDP handler has stored the session (cuventransport/tcp_term_speculative.go).
//
// When the bet is wrong (the 200 comes back without trm, the request fails, or a speculative stream gets an answer
// TCP-TERM never gives: an old relay's decoy), the speculative streams are cancelled, their flows reset once (the
// SYN was answered locally), and every later SYN rides WireGuard, as after carrier.trmRefused.
//
// Never outside 标准 (tcpTerm.standard), never as 0-RTT data (the hook runs for the 1-RTT request only), never with
// the post-quantum PSK rotation (which must finish before any inner packet).

// tcpTermSpeculative is SetSpeculativeFirstFlight's switch.
var tcpTermSpeculative atomic.Bool

// SetSpeculativeFirstFlight turns the speculative first flight on or off for tunnels opened afterwards (off by
// default). It needs TCP-TERM with the optimistic open, and does nothing for a tunnel whose
// Config.RelayGrantedSpeculative is false.
func SetSpeculativeFirstFlight(on bool) { tcpTermSpeculative.Store(on) }

// SpeculativeFirstFlight reports the switch.
func SpeculativeFirstFlight() bool { return tcpTermSpeculative.Load() }

// speculativeOpens counts CONNECT streams opened before their carrier's 200 (tests and the lab).
var speculativeOpens atomic.Uint64

// SpeculativeOpens returns how many TCP-TERM streams this process opened speculatively.
func SpeculativeOpens() uint64 { return speculativeOpens.Load() }

const (
	specPending = iota // the CONNECT-UDP request is unanswered
	specGranted        // its 200 granted trm: the connection is the first carrier's
	specRefused        // no trm, the request failed, or a stream got a non-TCP-TERM answer
)

// termSpec is the connection of a tunnel's first HTTPS/3 request flight, usable for TCP-TERM streams before the
// relay's answer.
type termSpec struct {
	conn          *quic.Conn
	client        *http3.ClientConn
	authorization string
	path          string // SpeculativeHeader's value

	mu      sync.Mutex
	state   int
	carrier *https3Carrier
	// streams are the speculative streams whose answer has not been read: a refusal cancels them.
	streams map[*http3.RequestStream]struct{}
	// slot is the connection's second flight datagram, which a stream opened before it left waits for
	// (flight_slot.go); nil without the browser flight.
	slot *flightSlot
}

// earlyReady reports whether a tunnel with cfg may return from Open before its first carrier is authorized, and
// speculate on it: the switch, 标准 with TCP-TERM and its optimistic open, HTTPS/3 as the first carrier, 握手合并
// (so the WireGuard peer exists and stages packets), the app's word that the relay granted spc, and no post-quantum
// rotation, and a certificate pin (the pin-only rule).
//
// The pin-only rule: a speculative stream carries a device connection's destination and first bytes before the
// relay has shown it holds the relay key (its 200 to the CONNECT-UDP request). With a pin only the relay's own
// certificate completes the handshake, so nothing leaves before that 200 to any other server; with a name and the
// system's CAs alone, any certificate a CA issued for the name (a mis-issuance, an interception appliance the device
// trusts) would receive them. Such a configuration keeps today's order: the 200 first.
func earlyReady(cfg Config, carriers []Carrier, coalescing bool) bool {
	return tcpTermSpeculative.Load() && tcpTermOptimistic.Load() && cfg.HTTPS3 && cfg.TCPTermination &&
		len(cfg.CertificatePin) != 0 &&
		cfg.Mode == ModeStandard && cfg.RelayGrantedSpeculative && !cfg.PQPresharedKeyRotation && !cfg.PQEarlyIfGranted && coalescing &&
		len(carriers) > 0 && carriers[0] == CarrierHTTPS3
}

// speculate arms the speculative link on p, whose 1-RTT CONNECT-UDP request has just been written. It returns nil
// when the tunnel does not speculate (any more).
func (t *tcpTerm) speculate(p *https3Pending) *termSpec {
	if t == nil || !t.hint || t.firstDone.Load() || !t.standard.Load() || !tcpTermSpeculative.Load() ||
		!tcpTermOptimistic.Load() {
		return nil
	}
	connection := p.qc.Conn
	state := connection.ConnectionState()
	if !state.TLS.HandshakeComplete {
		return nil
	}
	authorization, err := cuventransport.HTTPS3AuthorizationSession(t.relayKey, cuventransport.TLSSessionFromQUIC(state))
	if err != nil {
		return nil
	}
	spec := &termSpec{conn: connection, client: p.client, authorization: authorization,
		path: cuventransport.ConnectUDPPathForKey(t.relayKey), streams: map[*http3.RequestStream]struct{}{}, slot: p.slot}
	if old := t.spec.Swap(spec); old != nil {
		old.refuse() // an earlier attempt's connection (another address, a retried race)
	}
	return spec
}

// speculating returns the speculative link while a new SYN may use it: no carrier installed yet, the link not
// refused, its connection alive, 标准, and no recent 503.
func (t *tcpTerm) speculating() *termSpec {
	spec := t.spec.Load()
	if spec == nil || t.firstDone.Load() || t.mgr.current.Load() != nil || !t.standard.Load() ||
		!tcpTermOptimistic.Load() || time.Duration(t.now().UnixNano()-t.busyAt.Load()) <= tcpTermOptimisticHold {
		return nil
	}
	if spec.conn.Context().Err() != nil {
		return nil
	}
	spec.mu.Lock()
	defer spec.mu.Unlock()
	if spec.state == specRefused {
		return nil
	}
	return spec
}

// endSpeculation ends the tunnel's speculation: its first carrier is installed (granted() serves from here), or the
// tunnel's opening ended.
func (t *tcpTerm) endSpeculation() {
	if t == nil {
		return
	}
	t.firstDone.Store(true)
	t.spec.Store(nil)
}

// refuseSpeculation refuses the tunnel's speculation, if any: its waiting streams are cancelled and their flows
// reset (the opening failed).
func (t *tcpTerm) refuseSpeculation() {
	if t == nil {
		return
	}
	spec := t.spec.Load()
	if spec == nil {
		return
	}
	spec.refuse()
	t.awaitFlowsEnded()
}

// awaitFlowsEnded lets the flows of a refused speculation end at the device before the netstack and its pump go.
// Their streams fail (cancelled here, or with the connection of a failed opening), each termConn ends, the netstack
// closes the device's connection, and the pump carries that packet to the device: it returns once no terminated flow
// is open and the pump has been quiet for resetQuiet, or after resetWait. Without it, the device's side of the
// tunnel could close with the close still queued, and the device's connection hung until its own timeout.
func (t *tcpTerm) awaitFlowsEnded() {
	start := time.Now()
	for {
		t.mu.Lock()
		open := 0
		for _, flow := range t.flows {
			if flow.open {
				open++
			}
		}
		t.mu.Unlock()
		quiet := time.Since(time.Unix(0, t.pumped.Load())) >= resetQuiet && time.Since(start) >= resetQuiet
		if (open == 0 && quiet) || time.Since(start) >= resetWait {
			return
		}
		time.Sleep(resetQuiet / 3)
	}
}

const (
	// resetQuiet is how long the netstack's pump must be idle for the closes of refused flows to count as sent.
	resetQuiet = 30 * time.Millisecond
	// resetWait bounds awaitFlowsEnded.
	resetWait = 500 * time.Millisecond
)

// prewarm creates the netstack before the first SYN, so the speculative flight does not pay for it.
func (t *tcpTerm) prewarm() {
	if t == nil {
		return
	}
	t.mu.Lock()
	_, _ = t.stackLocked()
	t.mu.Unlock()
}

// resolve takes the CONNECT-UDP request's outcome: carrier is the authorized carrier, or nil when the request
// failed. Without trm the speculation is refused.
func (s *termSpec) resolve(carrier *https3Carrier) {
	if carrier == nil || !carrier.relayFeatures().Granted(cuventransport.NegTrm) {
		if carrier != nil {
			carrier.trmRefused.Store(true)
		}
		s.refuse()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.carrier = carrier
	if s.state == specRefused {
		carrier.trmRefused.Store(true)
		return
	}
	s.state = specGranted
}

// refuse ends the speculation: the streams still waiting for an answer are cancelled (their flows reset), no new
// one opens, and the carrier this connection became, if any, terminates no more TCP.
func (s *termSpec) refuse() int {
	s.mu.Lock()
	s.state = specRefused
	carrier := s.carrier
	streams := s.streams
	s.streams = map[*http3.RequestStream]struct{}{}
	s.mu.Unlock()
	if carrier != nil {
		carrier.trmRefused.Store(true)
	}
	for stream := range streams {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	}
	return len(streams)
}

// track records a speculative stream until its answer is read; false when the speculation was refused meanwhile.
func (s *termSpec) track(stream *http3.RequestStream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == specRefused {
		return false
	}
	if s.state == specPending {
		speculativeOpens.Add(1)
	}
	s.streams[stream] = struct{}{}
	return true
}

func (s *termSpec) untrack(stream *http3.RequestStream) {
	s.mu.Lock()
	delete(s.streams, stream)
	s.mu.Unlock()
}

// firstFlight is https3Options.flight for a tunnel that opens with the speculative first flight: p's 1-RTT
// CONNECT-UDP request has been written. TCP-TERM may now open streams on p's connection, and Open returns.
func (m *carrierManager) firstFlight(p *https3Pending) func(*https3Carrier) {
	spec := m.trm.speculate(p)
	if m.flightWritten != nil {
		m.flightWrittenOnce.Do(func() { close(m.flightWritten) })
	}
	if spec == nil {
		return func(*https3Carrier) {}
	}
	return spec.resolve
}
