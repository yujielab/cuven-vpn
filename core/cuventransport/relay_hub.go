package cuventransport

import (
	"context"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

const (
	// relayIncomingQueue holds envelopes from one client between the
	// carrier's readers and the session loop; cover requests arrive there
	// too. Bursts arrive faster than one scheduling slice; 64 dropped a
	// share of them (BENCH7).
	relayIncomingQueue = 1024
	// relayUpstreamReadBuffer is the socket receive buffer of a session's
	// connection to WireGuard.
	relayUpstreamReadBuffer = 4 << 20
	// takeoverLimit is how many takeovers of one key and session ID the
	// relay performs within takeoverWindow before it suspends takeover for
	// them: one QR code imported on two devices would otherwise make them
	// take each other over forever.
	takeoverLimit = 3
	// maxDampersPerPeer bounds the takeover history of each relay key as a
	// multiple of MaxPeers.
	maxDampersPerPeer = 4
)

// Tests shorten these.
var (
	takeoverDelay      = 2 * time.Second
	takeoverWindow     = time.Minute
	takeoverSuspension = 10 * time.Minute
)

// relayHub is what the HTTP/3 and HTTP/2 carriers of one relay share: the key
// ring with the keys' routes and sessions, the WireGuard upstream, the
// MaxPeers session slots, the takeover registry and the cover limits.
type relayHub struct {
	// ring is looked up at request time, so a reload takes effect at once.
	ring *KeyRing
	// dupCopies is RelayConfig.FlowDupCopies (nil when unset).
	dupCopies *atomic.Uint64
	// fecSlots bounds the sessions holding LOSSY-1 codec memory (Negotiation.FECMaxSessions).
	fecSlots FECLimiter
	// maxSessionsPerKey bounds the concurrent sessions of one key; zero is
	// unlimited.
	maxSessionsPerKey int
	upstream          *net.UDPAddr
	idleTimeout       time.Duration
	slots             chan struct{}
	leases            *leaseRegistry
	maxCover          cover.Level
	limiter           *coverLimiter
	// tcpCarrier is announced in RelayHeader: the TCP carrier is served on
	// the relay's TCP port.
	tcpCarrier bool
	// speed serves the speed test routes; nil when they are disabled. It is
	// announced in RelayHeader.
	speed *speedService
	// firstFlightPadding: carrier responses carry Cuven-Relay-P (D14-P5c, firstflight.go).
	firstFlightPadding bool
	// counters are the operator counters (DESIGN19 PROBE-E, counters.go); nil when off.
	counters *RelayCounters
	// tcpTerm is TCP-TERM's relay-wide state (tcp_term.go); nil unless trm is offered.
	tcpTerm *tcpTermination
	// udpTerm is UDP-TERM's outbound side (udp_term_egress.go, RelayConfig.UDPTermEgress): nil unless the relay
	// offers utm, which it does only where it serves trm.
	udpTerm UDPTermEgress
	// speculative: spc is offered (-tcp-termination-speculative): CONNECT streams sent before their session's 200 are
	// served (tcp_term_speculative.go).
	speculative bool
	// negotiation is the relay's WP-NEG offer.
	negotiation Negotiation
	// dialUpstream opens a session's upstream: the loopback WireGuard, or
	// the next relay in chain mode.
	dialUpstream func(ctx context.Context) (io.ReadWriteCloser, error)
}

// grant is what negotiate granted one carrier session.
type grant struct {
	// cover is the granted cover level.
	cover cover.Level
	// bits are the granted WP-NEG positions: those the client asked for and
	// the relay offers.
	bits NegSet
}

// relayHeaders are the response headers negotiate chose for one session.
type relayHeaders struct {
	relay string // RelayHeader, always sent.
	x     string // RelayXHeader; empty for a client from before WP-NEG.
}

// set writes the headers to h.
func (r relayHeaders) set(h http.Header) {
	h.Set(RelayHeader, r.relay)
	if r.x != "" {
		h.Set(RelayXHeader, r.x)
	}
}

func newRelayHub(ring *KeyRing, cfg RelayConfig, opts HTTPS3Options, tcpCarrier bool) *relayHub {
	var speed *speedService
	if opts.SpeedTest {
		speed = newSpeedService(ring, tcpCarrier)
	}
	negotiation := cfg.Negotiation
	var tcpTerm *tcpTermination
	if negotiation.Offer.Has(NegTrm) {
		// TCP-TERM: only a relay whose WireGuard server is this host (a loopback upstream, no chain) terminates TCP,
		// so no new party sees a device's connections.
		if cfg.Upstream.Addr().IsLoopback() && negotiation.Upstream == nil {
			egress := newEgress()
			egress.allow = append([]netip.Prefix(nil), cfg.EgressAllow...)
			tcpTerm = newTCPTermination(cfg.MaxPeers, int64(min(carrierWindowBudget(), 1<<62)), egress, opts.Counters)
			tcpTerm.dial = exitDialer(cfg.ExitAddresses)
			tcpTerm.bound = len(cfg.ExitAddresses) > 0
		} else {
			negotiation.Offer &^= NegSetOf(NegTrm)
		}
	}
	var udpTermOut UDPTermEgress
	if tcpTerm != nil && negotiation.Offer.Has(NegUtm) {
		// UDP-TERM: only where TCP-TERM is served (a loopback upstream, no chain); the default egress unless the
		// relay command set one.
		udpTermOut = cfg.UDPTermEgress
		if udpTermOut == nil {
			egress := newEgress()
			egress.allow = append([]netip.Prefix(nil), cfg.EgressAllow...)
			udpTermOut = newUDPTerm(egress, cfg.ExitAddresses, opts.Counters)
		}
	} else {
		negotiation.Offer &^= NegSetOf(NegUtm)
	}
	if !negotiation.Offer.Has(NegUtm) {
		negotiation.Offer &^= NegSetOf(NegUfec) // UDP-TERM loss repair only with UDP-TERM
	}
	if tcpTerm == nil {
		// spc only means something with TCP-TERM.
		negotiation.Offer &^= NegSetOf(NegSpc)
	}
	return &relayHub{
		tcpTerm:            tcpTerm,
		udpTerm:            udpTermOut,
		speculative:        negotiation.Offer.Has(NegSpc),
		ring:               ring,
		dupCopies:          cfg.FlowDupCopies,
		fecSlots:           NewFECSlots(fecMaxSessions(cfg)),
		maxSessionsPerKey:  cfg.MaxSessionsPerKey,
		upstream:           net.UDPAddrFromAddrPort(cfg.Upstream),
		idleTimeout:        cfg.IdleTimeout,
		slots:              make(chan struct{}, cfg.MaxPeers),
		leases:             newLeaseRegistry(cfg.MaxPeers),
		maxCover:           cover.Level(opts.MaxCoverLevel),
		limiter:            newCoverLimiter(opts.CoverBytesPerSecond),
		tcpCarrier:         tcpCarrier,
		speed:              speed,
		negotiation:        negotiation,
		dialUpstream:       cfg.Negotiation.Upstream,
		firstFlightPadding: opts.FirstFlightPadding,
		counters:           opts.Counters,
	}
}

// upstreamConn opens a session's upstream: chain mode's (Negotiation.Upstream) when set, else dialUpstream's.
func (h *relayHub) upstreamConn(ctx context.Context) (io.ReadWriteCloser, error) {
	if h.dialUpstream != nil {
		return h.dialUpstream(ctx)
	}
	return dialUpstream(h.upstream)
}

// dialUpstream connects a session to the WireGuard server. Builds with the tag sim (https_relay_sim.go, decide's)
// replace it with the Cuven Sim's in-memory upstream.
var dialUpstream = func(upstream *net.UDPAddr) (net.Conn, error) {
	peer, err := net.DialUDP("udp", nil, upstream)
	if err != nil {
		return nil, err
	}
	// Room for a burst from WireGuard while this session's goroutine is not scheduled; the default dropped most of
	// a downstream flood in the kernel (BENCH7). The kernel caps it at net.core.rmem_max, which the installer raises.
	_ = peer.SetReadBuffer(relayUpstreamReadBuffer)
	return peer, nil
}

// join registers a carrier session of entry's key, which cancel ends: a
// newer session of the key beyond maxSessionsPerKey ends it, and so does the
// removal of the key. It returns false once the key is removed. leave
// unregisters the session.
func (h *relayHub) join(entry *keyEntry, cancel context.CancelFunc) (leave func(), ok bool) {
	limit := h.maxSessionsPerKey
	if len(h.negotiation.ChainFrom.Keys) > 0 {
		// An upstream relay of chain mode carries many sessions on one key.
		if key, ok := entry.copyKey(); ok {
			if h.negotiation.ChainFrom.exemptKey(key) {
				limit = 0
			}
			clear(key)
		}
	}
	leaveEntry, ok := entry.join(limit, cancel)
	if !ok {
		return nil, false
	}
	stop := context.AfterFunc(entry.ctx, cancel)
	return func() {
		stop()
		leaveEntry()
	}, true
}

// acquire takes a session slot without waiting. release returns it.
func (h *relayHub) acquire() bool {
	select {
	case h.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (h *relayHub) release() { <-h.slots }

// negotiate reads the client's ClientHeader value and returns it, whether it
// was valid, the grant and the response headers. An absent or invalid header
// means an old client: no takeover, level 0, nothing granted and no
// RelayXHeader. A client that sent the WP-NEG items gets RelayXHeader with
// the positions it asked for that the relay offers.
func (h *relayHub) negotiate(value string) (ClientFeatures, bool, grant, relayHeaders) {
	return h.negotiateCarrier(value, true)
}

// negotiateTCP is negotiate for the TCP carrier, which rides the kernel's congestion control: it never grants a
// downlink controller (tcc, bb3; DESIGN17 E4).
func (h *relayHub) negotiateTCP(value string) (ClientFeatures, bool, grant, relayHeaders) {
	return h.negotiateCarrier(value, false)
}

// downlinkCC are the positions that choose the session's downlink controller (DESIGN17 E4).
var downlinkCC = NegSetOf(NegTCC, NegBB3, NegBB1)

// FECWithSplit (Solomon push, on) grants spl beside fec. A Data message too large for one datagram then goes as
// two unprotected Split envelopes instead of a capsule on the reliable stream, and every other message stays a
// numbered SeqData. fec declines what does not fit a SeqData envelope (FECSession.Send), and split takes only what
// does not fit the room, so the two never handle the same message. Split pieces carry no seq, so the loss judge
// sees no gap for them. The protected-pieces variant is shield-lossy1.md's design note, option 1.
var FECWithSplit = true

func (h *relayHub) negotiateCarrier(value string, quic bool) (ClientFeatures, bool, grant, relayHeaders) {
	client, ok := ParseClientFeatures(value)
	var granted grant
	if ok {
		granted.cover = min(cover.Level(client.CoverLevel), h.maxCover)
	}
	headers := relayHeaders{
		relay: RelayFeatures{TCP: h.tcpCarrier, Takeover: true, CoverLevel: int(granted.cover), Speed: h.speed != nil}.Header(),
	}
	if ok && client.Negotiates {
		// Every offered position comes from the relay flag registry (shp from -shape's flags_shape.go).
		granted.bits = client.Bits & h.negotiation.Offer &^ 1
		// One downlink controller at most: a client asking for both gets neither, and only HTTPS/3 sessions
		// have an outer controller to choose.
		if !quic || bits.OnesCount64(uint64(client.Bits&downlinkCC)) > 1 { // more than one controller asked: none
			granted.bits &^= downlinkCC
		}
		// ENVELOPE-V4: only on the carrier kinds the operator enabled; e4c (the AEAD choice) only with ev4, and it
		// is echoed so both ends derive the same key (it is part of the key derivation).
		if (quic && !h.negotiation.EnvelopeV4.H3) || (!quic && !h.negotiation.EnvelopeV4.TCP) {
			granted.bits &^= NegSetOf(NegEV4)
		}
		if !granted.bits.Has(NegEV4) {
			granted.bits &^= NegSetOf(NegE4C)
		}
		// DESIGN19 LOSSY-1: fec only on HTTPS/3 (the DATAGRAM path). Beside ev4 too: SeqData and Repair are envelope
		// kinds like any other, and wg's TestHTTPS3LossRepairOverEnvelopeV4 covers fec over envelope v4 (dropping fec
		// there, R3's interim rule, left the push's loss repair off on every HTTPS/3 connection once ev4 became the
		// default).
		if !quic {
			granted.bits &^= NegSetOf(NegFEC)
		}
		// DESIGN19 option C: Split envelopes only on HTTPS/3 (the DATAGRAM room), and never with fec in v1 (fec
		// wins; REGISTRY §1): a client asking for both gets at most one.
		// After the fec rule, so a fec dropped for ev4 does not cost the session spl.
		if !quic || granted.bits.Has(NegFEC) && !FECWithSplit {
			granted.bits &^= NegSetOf(NegSpl)
		}
		// R18 reliable carriage (reliable_carriage.go): HTTPS/3 only (the TCP carrier is reliable already). A session
		// granted rc sends nothing as a DATAGRAM, so loss repair, split envelopes and flow-start copies have no
		// work: they are withdrawn rather than run over a reliable stream.
		if !quic {
			granted.bits &^= NegSetOf(NegRC, NegOrd, NegRCG)
		}
		if granted.bits.Has(NegRC) {
			// rcg (gated_carriage.go) is the other way to use the stream and keeps fec, dup and spl: never both.
			granted.bits &^= NegSetOf(NegFEC, NegSpl, NegDup, NegOrd, NegRCG)
		}
		// R18 ordered loss repair (fec_order.go) is a way to run fec: never without it.
		if !granted.bits.Has(NegFEC) {
			granted.bits &^= NegSetOf(NegOrd)
		}
		// TCP-TERM slice 1: CONNECT streams on HTTPS/3 only (the HTTP/2 carrier follows).
		if !quic {
			granted.bits &^= NegSetOf(NegTrm)
		}
		// spc (speculative CONNECT streams, tcp_term_speculative.go) only with trm.
		if !granted.bits.Has(NegTrm) {
			granted.bits &^= NegSetOf(NegSpc, NegUtm)
		}
		if !granted.bits.Has(NegUtm) {
			granted.bits &^= NegSetOf(NegUfec)
		}
		headers.x = relayExtrasHeader(h.negotiation, granted.bits)
	}
	return client, ok, granted, headers
}

// EnvelopeV4Kinds are the carrier kinds ev4 is granted on.
type EnvelopeV4Kinds struct{ H3, TCP bool }

// relayExtrasHeader formats the RelayXHeader value of a session granted
// bits. Items whose position was not granted are dropped. Every item has a
// fixed maximum width, so the value never exceeds MaxRelayXHeader
// (TestRelayXMaximumWidth).
func relayExtrasHeader(n Negotiation, bits NegSet) string {
	var extras RelayExtras
	if n.Extras != nil && bits != 0 {
		extras = n.Extras(bits)
	}
	extras.Granted = bits
	extras.dropUngranted()
	return extras.Header()
}

// claim registers the lease of an authorized session of entry's key (SPEC4
// §3.2). cancel ends the session; the returned function releases the lease.
func (h *relayHub) claim(entry *keyEntry, client ClientFeatures, valid bool, cancel func()) func() {
	if !valid || client.SessionID == ([SessionIDSize]byte{}) {
		return func() {}
	}
	return h.leases.claim(leaseID{key: entry.id, sid: client.SessionID}, cancel)
}

// envelopeConn is one authorized carrier stream as the session loop sees it.
type envelopeConn interface {
	// serve runs the carrier's readers and writers until ctx ends or the
	// carrier fails, offering every envelope from the client to incoming.
	// It returns only when all of them have stopped.
	serve(ctx context.Context, incoming chan<- inbound)
	// send writes one envelope; QUIC may fall back to a capsule. It drops
	// the envelope under backpressure. An error ends the session.
	send(envelope []byte) error
	// sendCover writes one cover envelope without a reliable fallback and
	// without waiting. It reports false when it dropped it.
	sendCover(envelope []byte) bool
	// maxEnvelope is the largest envelope send writes now without a slower
	// path.
	maxEnvelope() int
	// busy reports data waiting to be written, or a smoothed RTT above 1.5
	// times the minimum RTT and at least cover.CongestionFloor above it.
	busy() bool
	// close closes the carrier's connection: the QUIC connection or the TCP
	// connection. It is idempotent.
	close()
}

// hubSession is the sending half of one session. It implements coverOutput.
type hubSession struct {
	conn  envelopeConn
	codec *Codec
	// granted holds the WP-NEG positions this session was granted, for the
	// session's features (WP-PQ, N10, WP-CHAIN) to consult.
	granted NegSet
	// counters are the hub's operator counters (nil when off).
	counters *RelayCounters
	// sendMu serializes sends, so QUIC capsule fallbacks never interleave.
	sendMu sync.Mutex
	// split numbers this session's Split envelopes (DESIGN19 option C), nil unless spl was granted on HTTPS/3;
	// created with the session, as the client's reassembler is with its carrier session.
	split *SplitSender
	// splitGate and splitRTT decide per envelope whether it splits (SplitAdaptive: only while the room is
	// transiently low); set with split.
	splitGate SplitGate
	splitRTT  func() time.Duration
	// fec is LOSSY-1's state (fec_session.go), nil unless fec was granted on HTTPS/3.
	fec *FECSession
}

// AmbientLoss is FECLossObserver: the client-measured loss of the relay's sends goes to the session's loss-tolerant
// downlink controller, if it has one (trm with -trm-cc losstol; r17).
func (p relayFECPort) AmbientLoss(f float64) { trmAmbientLoss(p.h3.conn, f) }

// relayFECPort is an HTTPS/3 session as its FECSession sees it.
type relayFECPort struct {
	s  *hubSession
	h3 *h3EnvelopeConn
}

func (p relayFECPort) SendFEC(kind Kind, payload []byte) error {
	p.s.sendMu.Lock()
	defer p.s.sendMu.Unlock()
	packet, err := p.s.codec.SealLimit(ServerToClient, kind, payload, p.h3.maxEnvelope())
	if err != nil {
		return err
	}
	if !p.h3.queue.PushData(packet) {
		return ErrFECRefused
	}
	return nil
}

func (p relayFECPort) Room() int { return p.h3.maxEnvelope() }

func (relayFECPort) NoteFEC(int) {} // the relay keeps no data report; FECRelayCounters count the bytes

func (p relayFECPort) RTT() (time.Duration, time.Duration) {
	stats := p.h3.conn.ConnectionStats()
	return stats.SmoothedRTT, stats.MinRTT
}

// fecMaxSessions is the relay's bound on sessions with LOSSY-1 codec memory.
func fecMaxSessions(cfg RelayConfig) int {
	if cfg.Negotiation.FECMaxSessions > 0 {
		return cfg.Negotiation.FECMaxSessions
	}
	return max(1, cfg.MaxPeers/4)
}

var _ coverOutput = (*hubSession)(nil)

// srtt is the carrier's smoothed RTT for the split gate, zero when the session has no RTT source (a session built
// without the HTTPS/3 carrier, as in tests); SplitSettle then waits its 2 s floor.
func (s *hubSession) srtt() time.Duration {
	if s.splitRTT == nil {
		return 0
	}
	return s.splitRTT()
}

func (s *hubSession) send(kind Kind, data []byte) error {
	if s.fec != nil && kind == Data && s.fec.Send(data) {
		return nil // as SeqData (a message too large for one goes on as plain Data)
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if kind == Data {
		if a, ok := s.conn.(interface{ answerReady() }); ok {
			a.answerReady() // -browser-answer (browser_answer.go): the answer flight ends with this envelope
		}
	}
	// RelaySkipSealWhenFull: an envelope the carrier would drop anyway is not sealed (no counter, no AEAD work).
	if kind == Data && RelaySkipSealWhenFull {
		if f, ok := s.conn.(interface{ full() bool }); ok && f.full() {
			return nil
		}
	}
	room := s.conn.maxEnvelope()
	if s.split != nil && kind == Data && len(data)+s.codec.Overhead() > room && s.splitGate.Split(room, time.Now(), s.srtt()) {
		// Too large for one DATAGRAM: two Split envelopes rather than a capsule on the reliable stream.
		first, second, ok, err := SealSplitPair(s.codec, ServerToClient, s.split, data, room)
		if err != nil {
			return err
		}
		if ok {
			if err := s.conn.send(first); err != nil {
				return err
			}
			if err := s.conn.send(second); err != nil {
				return err
			}
			s.counters.addN(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSplitPiecesSent }, 2)
			return nil
		}
	}
	if len(data)+s.codec.Overhead() > room {
		// The envelope takes the fallback path whatever its padding, so pad it as usual rather than reveal its exact
		// length there (as the client does).
		room = MaxDatagramSize
	}
	if kind == Data && len(data) > ReliableMin() && ReliableUnpadded() {
		// R21 loss-8, held (reliable_unpadded.go, off by default): on a backlogged reliable stream the packets are
		// full whatever the envelope's padding, so it is sealed at its own size.
		if b, ok := s.conn.(interface{ streamBacklogged() bool }); ok && b.streamBacklogged() {
			room = len(data) + s.codec.Overhead()
		}
	}
	packet, err := s.codec.SealLimit(ServerToClient, kind, data, room)
	if err != nil {
		return err
	}
	// R18 reliable carriage: a Data message longer than ReliableMinMessage rides the request stream of a session
	// granted rc; everything else stays a DATAGRAM (reliable_carriage.go).
	if kind == Data && len(data) > ReliableMin() {
		if r, ok := s.conn.(interface{ sendStream([]byte) bool }); ok && r.sendStream(packet) {
			return nil
		}
	}
	return s.conn.send(packet)
}

func (s *hubSession) sendData(payload []byte) error { return s.send(Data, payload) }

func (s *hubSession) sendCover(body []byte, dataLen int) bool {
	if s.fec != nil && s.fec.SendCover(max(dataLen, len(body))) {
		return true // P6: numbered as a Data message of its size would be (fec_cover.go)
	}
	envelope, err := s.codec.SealCover(ServerToClient, body, dataLen, s.conn.maxEnvelope())
	if err != nil {
		return false
	}
	if c, ok := s.conn.(interface{ sendCoverAs([]byte, int) bool }); ok {
		return c.sendCoverAs(envelope, max(dataLen, len(body))) // P6: the path a data envelope of its size takes
	}
	return s.conn.sendCover(envelope)
}

func (s *hubSession) maxDataLen() int { return max(0, s.conn.maxEnvelope()-s.codec.Overhead()) }

func (s *hubSession) busy() bool { return s.conn.busy() }

// runSession relays one authorized carrier stream until it fails, its client
// sends no WireGuard frame for the idle timeout (https3RequestTimeout before
// the first one), or ctx ends. cancel cancels ctx. Every exit closes the
// carrier's connection. Replays need no relay-side cache: the codec key is
// unique to the stream or connection, and QUIC and TLS discard duplicates.
func (h *relayHub) runSession(ctx context.Context, cancel context.CancelFunc, conn envelopeConn, codec *Codec, granted grant) {
	if granted.bits.Has(NegShp) {
		// Only a session whose client asked for shp, on a relay with a shaper: its downstream envelopes follow
		// the provable size channel (relay_shape.go); every other session keeps the default padding.
		if policy := relaySessionPolicy(uint64(granted.bits)); policy != nil {
			codec = codec.WithSizePolicy(policy)
		}
	}
	if _, h3 := conn.(*h3EnvelopeConn); h3 && LeanWire() && !granted.bits.Has(NegShp) {
		codec = codec.WithSizePolicy(LeanEnvelopePolicy{Inner: codec.policy}) // leanwire.go
	}
	session := &hubSession{conn: conn, codec: codec, granted: granted.bits, counters: h.counters}
	var splits *SplitReassembler
	var splitRTT func() time.Duration
	if h3, ok := conn.(*h3EnvelopeConn); ok && granted.bits.Has(NegSpl) {
		session.split, splits = new(SplitSender), NewSplitReassembler()
		splitRTT = func() time.Duration { return h3.conn.ConnectionStats().SmoothedRTT }
		session.splitRTT = splitRTT
	}
	if h3, ok := conn.(*h3EnvelopeConn); ok && granted.bits.Has(NegFEC) {
		session.fec = NewFECSession(relayFECPort{session, h3}, h.fecSlots, &FECRelayCounters, false)
		session.fec.SetCoverMessages(true) // P6 (fec_cover.go)
		if granted.bits.Has(NegRCG) {
			session.fec.SetRepairGate(h3.gateState.Paused) // no repair for what rides the stream (gated_carriage.go)
		}
		defer session.fec.Close()
	}
	if h3, ok := conn.(*h3EnvelopeConn); ok && labReliableDebug.Load() != nil {
		go h3.labDebugLoop(ctx.Done(), session.fec) // a lab aid (reliable_carriage.go)
	}
	// R18 ordered loss repair: packets a gap's deadline releases come from the session's timer (fec_order.go).
	var fecAsync chan []byte
	if session.fec != nil && granted.bits.Has(NegOrd) {
		fecAsync = make(chan []byte, fecOrderWindow)
		session.fec.SetOrdered(func(m []byte) {
			select {
			case fecAsync <- m:
			default:
			}
		})
	}
	relayed := &relayedOnce{counters: h.counters} // PROBE-E's carrier_relayed
	rc := newRelayCover(granted.cover, session, h.limiter)
	// LOSSY-E (relay_dup.go): only for a client that asked for dup, on the HTTPS/3 carrier.
	var dup *relayDup
	if h3, ok := conn.(*h3EnvelopeConn); ok && granted.bits.Has(NegDup) {
		dup = newRelayDup(func(message []byte) error {
			if h3.gateState.On() {
				return errDupGated // rcg: the stream delivers the original, a copy would be spent bytes
			}
			return session.send(Data, message)
		})
		dup.counter = h.dupCopies
		defer dup.stop()
	}
	replay := newHandshakeReplay() // duplicate initiations, and -handshake-replay (relay_hsreplay.go)
	var workers sync.WaitGroup
	var peer io.ReadWriteCloser
	defer func() {
		cancel()
		conn.close()
		if splits != nil {
			h.counters.addN(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSplitIncomplete }, splits.Incomplete())
		}
		if peer != nil {
			peer.Close()
		}
		workers.Wait()
		if q, ok := conn.(interface {
			queueDrops() (overflow, codel uint64)
		}); ok {
			overflow, codel := q.queueDrops()
			h.counters.addN(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSendqOverflow }, overflow)
			h.counters.addN(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSendqCoDel }, codel)
		}
	}()

	incoming := make(chan inbound, relayIncomingQueue)
	workers.Go(func() {
		defer cancel()
		conn.serve(ctx, incoming)
	})
	if rc != nil {
		workers.Go(func() { rc.run(ctx) })
	}

	var cleartext [MaxDatagramSize]byte
	var splitBuf [SplitMaxMessage]byte
	activity := time.AfterFunc(https3RequestTimeout, cancel)
	defer activity.Stop()
	// upw queues the datagrams to WireGuard while more envelopes wait in incoming, and is flushed before the loop
	// blocks (RelaySocketBatch, udpbatch.go); without batching it writes each at once.
	var upw *hubUpstreamWriter
	// forward writes one WireGuard message from the client upstream, dialing it (and starting the downstream
	// reader) on the first.
	forward := func(payload []byte) error {
		if !isWireGuardFrame(payload) {
			return nil
		}
		response, drop := replay.upstream(payload)
		if drop {
			return nil // an unanswered duplicate initiation: wireguard-go could accept both
		}
		if response != nil {
			// A resent initiation the server already answered: its response again, not the copy upstream.
			return session.send(Data, response)
		}
		if peer == nil {
			var err error
			if peer, err = h.upstreamConn(ctx); err != nil {
				return err
			}
			upstream := peer
			workers.Go(func() {
				defer cancel()
				readUpstream(upstream, func(response []byte) bool { // recvmmsg batches (relay_batch.go)
					if !isWireGuardFrame(response) || rc.downstream(response) {
						return true
					}
					replay.downstream(response)
					if session.send(Data, response) != nil {
						return false
					}
					relayed.downstream()
					dup.observe(response)
					return true
				})
			})
		}
		if upw == nil {
			upw = newHubUpstreamWriter(peer)
		}
		if err := upw.write(payload); err != nil {
			return err
		}
		relayed.upstream()
		activity.Reset(h.idleTimeout)
		return nil
	}
	var fecOut [][]byte
	for {
		if upw != nil && upw.queued() && len(incoming) == 0 {
			if upw.flush() != nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case m := <-fecAsync:
			if forward(m) != nil {
				return
			}
		case in := <-incoming:
			kind, payload, err := codec.openInbound(ClientToServer, cleartext[:0], in)
			if err != nil {
				if codec.Desynced(ClientToServer) {
					return // ENVELOPE-V4 §4.3: the client reopens with a fresh key and counter
				}
				continue
			}
			switch kind {
			case Probe:
				// The policy sizes the ACK on its own, so it does not mirror the probe.
				if err := session.send(ProbeAck, payload); err != nil {
					return
				}
				continue
			case Cover:
				// Cover never reaches WireGuard and never counts as activity.
				rc.request(payload)
				continue
			case Data:
			case Split:
				if splits == nil {
					continue
				}
				id, index, piece, err := ParseSplit(payload)
				if err != nil {
					continue
				}
				h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSplitPiecesReceived })
				joined, ok := splits.Add(id, int(index), SplitCount, piece, time.Now(), splitRTT(), splitBuf[:0])
				if !ok {
					continue
				}
				payload = joined
			case SeqData, Repair:
				if session.fec == nil {
					continue
				}
				fecOut = fecOut[:0]
				session.fec.Receive(kind, payload, func(m []byte) { fecOut = append(fecOut, m) })
				for _, m := range fecOut {
					if forward(m) != nil {
						return
					}
				}
				continue
			default:
				continue
			}
			if forward(payload) != nil {
				return
			}
		}
	}
}

// leaseID names the sessions of one device configuration: a relay key (the
// id of its key ring entry) and the client's session ID.
type leaseID struct {
	key uint64
	sid [SessionIDSize]byte
}

type lease struct {
	cancel func()
}

// takeoverDamper is the takeover history of one leaseID.
type takeoverDamper struct {
	takeovers []time.Time // Within takeoverWindow, oldest first.
	suspended time.Time   // Takeover is suspended until then.
	lastUsed  time.Time
}

// leaseRegistry implements session takeover: an authorized session closes
// the older sessions of the same key and session ID takeoverDelay after it
// was authorized, unless the damper suspended takeover for them.
type leaseRegistry struct {
	max     int
	now     func() time.Time
	mu      sync.Mutex
	count   int
	leases  map[leaseID][]*lease
	dampers map[leaseID]*takeoverDamper
	// keyDampers counts the dampers of each relay key, at most
	// maxDampersPerPeer×max, so that one key cannot use up the takeover
	// history of the others.
	keyDampers map[uint64]int
}

func newLeaseRegistry(max int) *leaseRegistry {
	return &leaseRegistry{
		max:        max,
		now:        time.Now,
		leases:     make(map[leaseID][]*lease),
		dampers:    make(map[leaseID]*takeoverDamper),
		keyDampers: make(map[uint64]int),
	}
}

// claim registers a lease whose session cancel ends, and schedules the
// sessions it takes over to end. It returns the function that releases the
// lease. A full registry registers nothing; the session then runs without a
// lease, as for an old client. A takeover the damper cannot record is not
// performed: the older sessions stay, as for an old client.
func (r *leaseRegistry) claim(id leaseID, cancel func()) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var victims []*lease
	if old := r.leases[id]; len(old) > 0 && !r.suspendedLocked(id, now) && r.recordTakeoverLocked(id, now) {
		victims = old
		delete(r.leases, id)
		r.count -= len(old)
	}
	for _, victim := range victims {
		time.AfterFunc(takeoverDelay, victim.cancel)
	}
	if r.count >= r.max {
		return func() {}
	}
	l := &lease{cancel: cancel}
	r.leases[id] = append(r.leases[id], l)
	r.count++
	return sync.OnceFunc(func() { r.release(id, l) })
}

func (r *leaseRegistry) release(id leaseID, l *lease) {
	r.mu.Lock()
	defer r.mu.Unlock()
	leases := r.leases[id]
	for i, candidate := range leases {
		if candidate == l {
			leases = append(leases[:i:i], leases[i+1:]...)
			r.count--
			break
		}
	}
	if len(leases) == 0 {
		delete(r.leases, id)
	} else {
		r.leases[id] = leases
	}
}

func (r *leaseRegistry) suspendedLocked(id leaseID, now time.Time) bool {
	d := r.dampers[id]
	return d != nil && now.Before(d.suspended)
}

// recordTakeoverLocked counts one takeover; more than takeoverLimit within
// takeoverWindow suspend takeover for id. It reports false, and records
// nothing, when id's key already has its maximum of dampers.
func (r *leaseRegistry) recordTakeoverLocked(id leaseID, now time.Time) bool {
	r.pruneDampersLocked(now)
	d := r.dampers[id]
	if d == nil {
		if r.keyDampers[id.key] >= maxDampersPerPeer*r.max {
			return false
		}
		d = &takeoverDamper{}
		r.dampers[id] = d
		r.keyDampers[id.key]++
	}
	d.lastUsed = now
	recent := d.takeovers[:0]
	for _, at := range d.takeovers {
		if now.Sub(at) < takeoverWindow {
			recent = append(recent, at)
		}
	}
	d.takeovers = append(recent, now)
	if len(d.takeovers) > takeoverLimit {
		d.suspended = now.Add(takeoverSuspension)
		d.takeovers = d.takeovers[:0]
	}
	return true
}

func (r *leaseRegistry) pruneDampersLocked(now time.Time) {
	for id, d := range r.dampers {
		if now.Sub(d.lastUsed) >= takeoverWindow && !now.Before(d.suspended) {
			delete(r.dampers, id)
			if r.keyDampers[id.key]--; r.keyDampers[id.key] <= 0 {
				delete(r.keyDampers, id.key)
			}
		}
	}
}
