package wg

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// retireDelay is how long a replaced carrier stays open for packets in flight.
const retireDelay = 2 * time.Second

// sinkQueueSize bounds the envelopes waiting for WireGuard's receive loop.
// Bursts arrive faster than one scheduling slice (BENCH7), so it is as large
// as the carriers' receive queues.
const sinkQueueSize = 1024

var errNoCarrier = errors.New("Cuven relay carrier is reconnecting")

// pendingCarrier is a carrier after phase 1 (TCP and TLS, or the QUIC
// handshake), before its request is authorized.
type pendingCarrier interface {
	// authorize runs phase 2 and returns the carrier and its envelope
	// codec. On error the connection is closed.
	authorize(ctx context.Context) (carrierConn, *cuventransport.Codec, error)
	// abandon closes a connection that lost the race.
	abandon()
}

// earlyProber is a pendingCarrier that can send the first relay probe in its
// request body, right behind the request headers (RFC 9298 §5: a client may
// send optimistically). The relay reads the body only once it has authorized
// the request, so the ProbeAck comes back with the response, one round trip
// sooner than a probe sent after it. A relay that rejects the request never
// reads it.
type earlyProber interface {
	pendingCarrier
	authorizeWithProbe(ctx context.Context, token []byte) (carrierConn, *cuventransport.Codec, error)
}

// carrierDialers run phase 1 of each carrier; tests replace them.
type carrierDialers struct {
	quic func(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error)
	tcp  func(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error)
	udp  func(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error)
}

// activeCarrier is an authorized carrier and its codec.
type activeCarrier struct {
	// desynced is set once its version 4 codec desynced and it was closed (counted once).
	desynced atomic.Bool
	conn     carrierConn
	codec    *cuventransport.Codec
	// splitOut and splitIn are this carrier session's Split envelope sender and reassembler (DESIGN19 option C),
	// created together when the session's spl grant allows it (newCarrierSplit), nil otherwise.
	splitOut *cuventransport.SplitSender
	splitIn  *cuventransport.SplitReassembler
	// splitGate decides per envelope whether an oversize one splits (SplitAdaptive).
	splitGate cuventransport.SplitGate
	// splitWire holds the wire bytes of Split pieces received since the last completed message.
	splitWire atomic.Int64
	// fec is the carrier session's LOSSY-1 state (fec.go), nil unless an HTTPS/3 relay granted fec.
	fec *cuventransport.FECSession
	// retired holds the counters already added to the manager's retired
	// totals when the carrier was replaced.
	retired carrierTotals
	// migrateCalls counts the supervisor's migrate calls on the carrier;
	// each may leave a socket open on a QUIC connection (netpath.MaxPaths).
	// Only the supervisor goroutine touches it.
	migrateCalls int
	// installed is when install made the carrier current, written before
	// the carrier is published (CarrierLimits' age).
	installed time.Time
	// path is the path the carrier was dialed on or last migrated to, written before the carrier is published and
	// then only by the supervisor (handleNetwork's debounce).
	path netpath.Hint
}

type carrierTotals struct{ packets, sent, received, capsules, capsuleDrops, datagrams uint64 }

func (ac *activeCarrier) totals() carrierTotals {
	var t carrierTotals
	if ac.conn.kind() != CarrierUDP {
		// Envelopes on raw UDP are already counted by the bind.
		t.packets = ac.conn.packetsReceived()
	}
	stats := ac.conn.stats()
	t.sent, t.received = stats.bytesSent, stats.bytesReceived
	t.capsules, t.capsuleDrops, t.datagrams = stats.capsules, stats.capsuleDrops, stats.datagrams
	return t
}

// inboundItem is one envelope a carrier received, with the carrier that
// received it, for the bind to open.
type inboundItem struct {
	buf  *[cuventransport.MaxDatagramSize]byte
	n    int
	from *activeCarrier
	// owned, when set, is the envelope itself (H3, hotpath.go): a slice the carrier gave away, used in place of
	// buf, which is then nil.
	owned []byte
}

// ownedReader is a carrier whose readPacket returns a slice it never touches again, so the pump may pass it on
// without copying it (H3).
type ownedReader interface{ readsOwned() bool }

// envelope is the item's envelope bytes.
func (item inboundItem) envelope() []byte {
	if item.buf == nil {
		return item.owned
	}
	return item.buf[:item.n]
}

// release returns the item's pooled buffer, if any.
func (item inboundItem) release() {
	if item.buf != nil {
		envelopeBuffers.Put(item.buf)
	}
}

var envelopeBuffers = sync.Pool{New: func() any { return new([cuventransport.MaxDatagramSize]byte) }}

// carrierManager owns the tunnel's carriers: it selects, authorizes and
// replaces them under the unchanged WireGuard device, feeds the bind and
// implements coverLink.
type carrierManager struct {
	// gap holds WireGuard data messages sent while no carrier is current (gap_hold.go; EnableGapHold).
	gap gapHold
	// demandAt is when touchProbeDemand last passed its throttle (Unix nanoseconds; outage_recover.go).
	demandAt atomic.Int64
	// flowFair runs the HTTPS/3 carrier's send queue in fair mode (flow_sched.go, Config.FlowFairQueue).
	flowFair bool
	// recentCopies remembers the latest received transport messages, so the relay's LOSSY-E copies are not taken
	// for inner activity (flow_dup.go).
	recentCopies dupSeen
	// trm is TCP-TERM's state (tcpterm.go), nil when off.
	trm *tcpTerm
	// flightWritten, with the speculative first flight (tcpterm_speculative.go), is closed when the tunnel's first
	// HTTPS/3 CONNECT-UDP request has been written; nil otherwise.
	flightWritten     chan struct{}
	flightWrittenOnce sync.Once
	// addressRace runs the staggered address race (Config.AddressRace, DESIGN19 REL-A).
	addressRace bool
	// sequentialCarriers starts a carrier only after the one before it failed (Config.SequentialCarriers): no two
	// legs toward the relay at once.
	sequentialCarriers bool
	// attempts caps the carrier races per minute (connectAny), whoever asks: a reconnect storm, an upgrade, a redial.
	attempts attemptLimiter
	// ipBlocked is set when the IP-freeze rule marks the relay address likely blocked (ServerIPLikelyBlocked).
	ipBlocked    atomic.Bool
	endpointSpec string
	// alt is 备用服务器地址's state (alternates.go): the profile's alternate relay endpoints, empty unless
	// EnableAlternateRelays was on at Open.
	alt     alternateState
	allowed [4]bool // indexed by Carrier
	// preferred is the first of Config.Carriers: the carrier the race starts
	// with and the supervisor returns to.
	preferred Carrier
	dial      carrierDialers
	caches    *SessionCaches
	health    healthConfig
	// fast are the fast throttle path's parameters (throttle_fast.go).
	fast fastParams
	// fastOverride turns the fast path on for this manager alone (tests).
	fastOverride bool
	obf          *clientObfuscation
	// opening plans each carrier's request flight (DESIGN15 I2b); nil plans today's. relayID names the relay to
	// its grant memory.
	opening *openingScheduler
	relayID string
	// idle is the inner-activity state of local idle (DESIGN19 COST-5a, wg/idle.go).
	idle idleState

	// endpoints are the relay addresses; the supervisor re-resolves host
	// names on reconnects. endpoint is the one in use.
	endpointsMu sync.Mutex
	endpoints   []netip.AddrPort
	endpoint    netip.AddrPort

	current atomic.Pointer[activeCarrier]
	sink    chan inboundItem
	closing chan struct{}
	close   sync.Once

	waitMu  sync.Mutex
	waiters map[[cuventransport.TokenSize]byte]chan struct{}

	envelopes       atomic.Uint64
	lastAct         atomic.Int64
	paddingSent     atomic.Int64
	paddingReceived atomic.Int64
	// v4Desyncs counts carriers closed because a version 4 codec desynced (ENVELOPE-V4 §4.3).
	v4Desyncs  atomic.Uint64
	reconnects atomic.Int64
	migrations atomic.Int64
	// rescues counts first carriers replaced before the first handshake (rescueStartup).
	rescues atomic.Int64
	// pathDebounced counts network changes handleNetwork dropped because the path ended where the carrier is (A1).
	pathDebounced atomic.Int64
	// pathProbes counts the path events passed to the carrier as a probe request (outage_recover.go probePathEvent).
	pathProbes atomic.Int64
	fallbacks  atomic.Int64
	// splitSent, splitReceived and splitIncomplete count Split envelope pieces sent and received and pairs the
	// reassemblers gave up on, across carrier swaps (netpath.Counters).
	splitSent, splitReceived, splitIncomplete atomic.Int64
	// fecCounters are LOSSY-1's across carriers; fecQueue holds recovered messages for receive (fec.go).
	fecCounters cuventransport.FECCounters
	fecQueue    chan []byte
	coverLevel  atomic.Uint32
	curve       atomic.Uint32
	lastSRTT    atomic.Int64
	// changedAt is when a carrier was last installed or the path under the
	// current one last changed (Unix nanoseconds); the throttle controller
	// waits health.switchDwell after it.
	changedAt atomic.Int64
	// freshAt is when the relay last showed it holds the session on a new path or carrier: an install, or a QUIC
	// migration it validated (Unix nanoseconds). REL-B's wake redial spares a carrier fresh since the sleep began.
	freshAt atomic.Int64
	// installedAt is when the current carrier was installed (wall-clock Unix nanoseconds, so a sleep counts): the
	// reconnect storm guard measures carrier lifetimes from it (carriers_supervise.go).
	installedAt atomic.Int64
	// innerReceived reads when wireguard-go last delivered an authenticated packet (memoryTUN.written); nil in
	// tests without a TUN.
	innerReceived func() int64
	// starts is the flow tagger (flow_sched.go): it tags each envelope with its inner flow and whether it starts a
	// flow (REL-4 part 1); nil in tests without a TUN.
	starts *flowTagger

	retiredMu sync.Mutex
	retired   carrierTotals
	floors    struct{ packets, sent, received, capsules, capsuleDrops, datagrams atomic.Uint64 }

	hint      atomic.Pointer[netpath.Hint]
	hintKnown atomic.Bool
	// resolveOnReconnect is set when the endpoint is a host name.
	resolveOnReconnect bool
	// raceCancel cancels the reconnect race in progress, so a network
	// change restarts it on the new path.
	raceCancel atomic.Pointer[context.CancelFunc]
	stallCh    chan struct{}
	netCh      chan struct{}
	// switchCh: another network on the same interface (Hint.Network changed without an interface change).
	switchCh chan struct{}
	// redialCh: Tunnel.Wake after a sleep longer than the idle timeout (DESIGN19 REL-B).
	redialCh chan struct{}
	checkCh  chan struct{}
	// initGuard resends an unanswered WireGuard handshake initiation (initiation_guard.go).
	initGuard initiationGuard
	// suspectCh: the watchdog's early suspicion or an OS path-risk hint (carriers_predial.go).
	suspectCh chan struct{}
	throttle  chan struct{}
	sendSeen  atomic.Bool
	watchdog  *netpath.Watchdog
	// peerKeepalive is Peer.SendKeepalive once the peer is configured.
	peerKeepalive atomic.Pointer[func()]
	fail          func(error)
	failed        atomic.Bool
	// lastKind is the kind of the carrier before the current one; the
	// supervisor owns it.
	lastKind Carrier
	// shadow is the throttle shadow (DESIGN12 U3(d)): display-only tallies of the rule against A/B outcomes.
	shadow throttleShadow
	// throttleView is the throttle controller's latest windows (carriers_throttle.go, DESIGN17 E5).
	throttleView atomic.Pointer[ThrottleView]
	// pref is the mid-session carrier preference (carrier_switch.go, R17).
	pref carrierPref
	// hib is idle hibernation (carriers_hibernate.go, R18 prototype, default off).
	hib hibernateState
}

func newCarrierManager(spec string, endpoints []netip.AddrPort, hint netpath.Hint, caches *SessionCaches, health healthConfig) *carrierManager {
	m := &carrierManager{
		endpointSpec: spec,
		preferred:    CarrierHTTPS3,
		endpoints:    endpoints,
		endpoint:     endpoints[0],
		caches:       caches,
		health:       health,
		sink:         make(chan inboundItem, sinkQueueSize),
		fecQueue:     make(chan []byte, fecQueueSize()),
		closing:      make(chan struct{}),
		waiters:      make(map[[cuventransport.TokenSize]byte]chan struct{}),
		stallCh:      make(chan struct{}, 1),
		netCh:        make(chan struct{}, 1),
		switchCh:     make(chan struct{}, 1),
		redialCh:     make(chan struct{}, 1),
		checkCh:      make(chan struct{}, 1),
		suspectCh:    make(chan struct{}, 1),
		throttle:     make(chan struct{}, 1),
		fail:         func(error) {},
		fast:         fastDefaults,
	}
	m.pref.ch = make(chan struct{}, 1)
	m.hib.wakeCh = make(chan struct{}, 1)
	m.hint.Store(&hint)
	m.watchdog = netpath.NewWatchdog(m.received, m.rtt, func() { post(m.stallCh) })
	m.armWatchdogSuspicion() // REL-2 (carriers_predial.go)
	// The throttle shadow's candidate: a throttle module's classifier when one is in use.
	if p := activeThrottle.Load(); p != nil {
		m.shadow.classifier = p.Classifier
	}
	m.idle.init(time.Now())
	return m
}

// setCarriers allows carriers, Config.Carriers after validation; the first
// is the preferred one.
func (m *carrierManager) setCarriers(carriers []Carrier) {
	for _, carrier := range carriers {
		m.allowed[carrier] = true
	}
	m.preferred = carriers[0]
}

// preferredCarrier is the carrier the supervisor returns to: the first of
// Config.Carriers, except that 优先 TCP behaves as 自动 while the relay does
// not offer TCP.
func (m *carrierManager) preferredCarrier(now time.Time) Carrier {
	preferred := m.preferredKind()
	if preferred == CarrierTCP && m.allowed[CarrierHTTPS3] && m.caches.memory.tcpUnsupported(now) {
		return CarrierHTTPS3
	}
	return preferred
}

// preferredKind is the carrier a SetCarrierPreference pinned (R17), else the first of Config.Carriers.
func (m *carrierManager) preferredKind() Carrier {
	if p := m.pref.pinnedCarrier(); p != CarrierNone && m.allowed[p] {
		return p
	}
	return m.preferred
}

// noteChange records a carrier change or a path change for the throttle
// controller's dwell.
func (m *carrierManager) noteChange() { m.changedAt.Store(time.Now().UnixNano()) }

// sinceChange is the time since noteChange, or a very long time before it.
func (m *carrierManager) sinceChange(now time.Time) time.Duration {
	at := m.changedAt.Load()
	if at == 0 {
		return time.Duration(1<<63 - 1)
	}
	return now.Sub(time.Unix(0, at))
}

// currentEndpoint returns the relay address in use.
func (m *carrierManager) currentEndpoint() netip.AddrPort {
	m.endpointsMu.Lock()
	defer m.endpointsMu.Unlock()
	return m.endpoint
}

// post signals ch without blocking; signals coalesce.
func post(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (m *carrierManager) currentHint() netpath.Hint { return *m.hint.Load() }

// pathUsable reports whether a usable path exists; before the first
// NetworkChanged the path is unknown and assumed usable.
func (m *carrierManager) pathUsable() bool {
	return !m.hintKnown.Load() || m.currentHint().Available
}

// received counts what arrived from the relay on any carrier: authenticated
// envelopes plus transport packets (QUIC packets, TCP segments). The
// watchdog and the stall confirmation only compare it.
func (m *carrierManager) received() uint64 {
	m.retiredMu.Lock()
	total := m.envelopes.Load() + m.retired.packets
	m.retiredMu.Unlock()
	if ac := m.current.Load(); ac != nil && ac.conn.kind() != CarrierUDP {
		total += ac.conn.packetsReceived()
	}
	return monotonic(&m.floors.packets, total)
}

// monotonic returns the larger of value and the largest value returned
// before, so totals never decrease while a carrier is being replaced.
func monotonic(floor *atomic.Uint64, value uint64) uint64 {
	for {
		old := floor.Load()
		if value <= old {
			return old
		}
		if floor.CompareAndSwap(old, value) {
			return value
		}
	}
}

func (m *carrierManager) rtt() (time.Duration, time.Duration) {
	if ac := m.current.Load(); ac != nil {
		stats := ac.conn.stats()
		return stats.srtt, stats.rttvar
	}
	return 0, 0
}

// pump moves one carrier's envelopes to the sink until the carrier closes.
func (m *carrierManager) pump(ac *activeCarrier) {
	owned := false
	if r, ok := ac.conn.(ownedReader); ok && hotOwnedReceive.Load() {
		owned = r.readsOwned()
	}
	if d, ok := ac.conn.(directDeliverer); ok && hotDirectDatagrams.Load() {
		// H7 (hotpath.go): the carrier's datagram reader hands envelopes to the sink itself, one goroutine hop
		// fewer; this pump keeps whatever still comes through readPacket.
		d.setDeliver(func(envelope []byte) bool { return m.forward(ac, envelope, owned) })
	}
	for {
		envelope, err := ac.conn.readPacket()
		if err != nil {
			return
		}
		if !m.forward(ac, envelope, owned) {
			return
		}
	}
}

// directDeliverer is a carrier whose reader can hand envelopes to the manager directly (H7). deliver reports false
// once the carrier or the manager is closing.
type directDeliverer interface {
	setDeliver(deliver func(envelope []byte) bool)
}

// forward hands one envelope from ac to the bind's sink, as it is when owned (H3) or copied into a pooled buffer.
// It reports false once the manager or the carrier is closing.
func (m *carrierManager) forward(ac *activeCarrier, envelope []byte, owned bool) bool {
	if len(envelope) == 0 || len(envelope) > cuventransport.MaxDatagramSize {
		return true
	}
	var item inboundItem
	if owned {
		item = inboundItem{owned: envelope, n: len(envelope), from: ac}
	} else {
		buf := envelopeBuffers.Get().(*[cuventransport.MaxDatagramSize]byte)
		item = inboundItem{buf: buf, n: copy(buf[:], envelope), from: ac}
	}
	select {
	case m.sink <- item:
		return true
	case <-m.closing:
		item.release()
		return false
	case <-ac.conn.done():
		item.release()
		return false
	}
}

// receive implements the bind's receive function: it opens envelopes from
// the sink and returns WireGuard messages, handling probes and cover.
func (m *carrierManager) receive(closed <-chan struct{}, endpoint conn.Endpoint, packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
	count := 0
	for count < len(packets) {
		if len(packets[count]) < cuventransport.MaxPayloadSize {
			if count == 0 {
				return 0, io.ErrShortBuffer
			}
			break
		}
		// LOSSY-1 (fec.go): messages a repair recovered beyond the one its envelope's open returned.
		select {
		case msg := <-m.fecQueue:
			sizes[count] = copy(packets[count], msg)
			endpoints[count] = endpoint
			count++
			continue
		default:
		}
		var item inboundItem
		if count == 0 {
			select {
			case item = <-m.sink:
			case msg := <-m.fecQueue: // a release by the FEC session's timer (ordered repair) with nothing arriving
				sizes[count] = copy(packets[count], msg)
				endpoints[count] = endpoint
				count++
				continue
			case <-closed:
				return 0, net.ErrClosed
			}
		} else {
			select {
			case item = <-m.sink:
			default:
				return count, nil
			}
		}
		if size, ok := m.open(item, packets[count]); ok {
			sizes[count] = size
			endpoints[count] = endpoint
			count++
		}
	}
	return count, nil
}

// open authenticates one envelope into dst and reports a Data payload's
// length; other kinds are handled here.
func (m *carrierManager) open(item inboundItem, dst []byte) (int, bool) {
	wire := item.n
	kind, payload, err := item.from.codec.OpenTo(cuventransport.ServerToClient, dst[:0], item.envelope())
	item.release()
	if err != nil {
		if item.from.codec.Desynced(cuventransport.ServerToClient) && item.from.desynced.CompareAndSwap(false, true) {
			// ENVELOPE-V4 §4.3: close this request once; the manager reconnects (with its backoff) on a fresh key.
			m.v4Desyncs.Add(1)
			_ = item.from.conn.Close()
		}
		return 0, false
	}
	m.envelopes.Add(1)
	if udp, ok := item.from.conn.(*udpCarrier); ok {
		udp.envelopes.Add(1)
	}
	m.lastAct.Store(time.Now().UnixNano())
	padded := true
	if kind == cuventransport.Split { // DESIGN19 option C (split.go): a completed pair is one Data message
		// Each piece's padding is exact on arrival; the 混淆 layer gets the wire bytes of every piece since the last
		// completed message (a lost partner's piece included), so over time it sees all the bytes received.
		m.paddingReceived.Add(int64(wire - len(payload) - item.from.codec.Overhead()))
		item.from.splitWire.Add(int64(wire))
		n, ok := m.openSplit(item.from, payload, dst)
		if !ok {
			return 0, false
		}
		payload, kind, wire, padded = dst[:n], cuventransport.Data, int(item.from.splitWire.Swap(0)), false
	}
	if kind == cuventransport.SeqData || kind == cuventransport.Repair { // DESIGN19 LOSSY-1 (fec.go)
		if kind == cuventransport.Repair {
			// The repair's bytes are FEC (the data report's tag), not data or padding; a message it recovers is
			// booked as payload alone.
			m.obf.bookFEC(cover.Downstream, wire)
		}
		n, ok := m.openFEC(item.from, kind, payload, dst)
		if !ok {
			return 0, false
		}
		if kind == cuventransport.Repair {
			wire = n + envelopeOverhead
		}
		payload, kind, padded = dst[:n], cuventransport.Data, false
	}
	switch kind {
	case cuventransport.Data:
		if testDropReceived != nil && testDropReceived(payload) {
			return 0, false // a test's lost datagram
		}
		if isWireGuardResponse(payload) {
			m.noteResponse(payload)
		}
		if isWireGuardTransportData(payload) && !m.recentCopies.repeat(payload) {
			// The relay's LOSSY-E copy of a message already received is not inner activity (it would end Sleep).
			m.idle.noteInner(time.Now())
		}
		m.obf.receivedData(ledgerWire(item.from, wire, padded), payload)
		if padded {
			m.paddingReceived.Add(int64(wire - len(payload) - item.from.codec.Overhead()))
		}
		return len(payload), true
	case cuventransport.Cover:
		m.obf.receivedCover(wire)
	case cuventransport.ProbeAck:
		m.ack(payload)
	}
	return 0, false
}

// testDropReceived, set only by tests before a tunnel opens, loses the received messages it returns true for, as a
// lossy path loses their datagrams.
var testDropReceived func(payload []byte) bool

func (m *carrierManager) ack(token []byte) {
	if len(token) != cuventransport.TokenSize {
		return
	}
	var key [cuventransport.TokenSize]byte
	copy(key[:], token)
	m.waitMu.Lock()
	defer m.waitMu.Unlock()
	if ch, ok := m.waiters[key]; ok {
		delete(m.waiters, key)
		close(ch)
	}
}

// probesPending reports whether a probe waits for its acknowledgment.
func (m *carrierManager) probesPending() bool {
	m.waitMu.Lock()
	defer m.waitMu.Unlock()
	return len(m.waiters) > 0
}

// send seals payload with ac's codec and writes it. It returns the envelope
// length.
func (m *carrierManager) send(ac *activeCarrier, kind cuventransport.Kind, payload []byte) (int, error) {
	wire, _, err := m.sendFramed(ac, kind, payload)
	return wire, err
}

// sendFramed is send that also returns the framing in wire: envelopeOverhead for one envelope, splitFraming for a
// Split pair. wire - len(payload) - framing is the padding.
func (m *carrierManager) sendFramed(ac *activeCarrier, kind cuventransport.Kind, payload []byte) (wire, framing int, err error) {
	return m.sendFramedTagged(ac, kind, payload, sendq.Tag{})
}

// sendFramedTagged is sendFramed with the payload's inner-flow tag for the carrier's send queue (flow_sched.go).
func (m *carrierManager) sendFramedTagged(ac *activeCarrier, kind cuventransport.Kind, payload []byte, tag sendq.Tag) (wire, framing int, err error) {
	return m.sendFramedAs(ac, kind, payload, tag, false)
}

// sendCopy sends a LOSSY-E copy of a WireGuard message (flow_dup.go). A copy is not inner activity: it never ends the
// local idle (Sleep) nor arms a throttle window, as its original already did.
func (m *carrierManager) sendCopy(ac *activeCarrier, message []byte) (int, error) {
	wire, _, err := m.sendFramedAs(ac, cuventransport.Data, message, sendq.Tag{}, true)
	return wire, err
}

// sendFramedAs is sendFramedTagged; copied marks a LOSSY-E copy (sendCopy).
func (m *carrierManager) sendFramedAs(ac *activeCarrier, kind cuventransport.Kind, payload []byte, tag sendq.Tag, copied bool) (wire, framing int, err error) {
	if ac == nil {
		return 0, 0, errNoCarrier
	}
	// Solomon push (CPU per GB): a Data envelope the carrier's full queue would drop is not sealed; nothing is sent.
	if kind == cuventransport.Data && SkipSealWhenFull && !tag.Start { // a flow start is admitted past a full queue
		if f, ok := ac.conn.(interface{ full() bool }); ok && f.full() {
			return 0, 0, nil
		}
	}
	limit := ac.conn.maxEnvelope()
	// DESIGN19 option C (split.go): a Data message too large for the datagram room goes as two Split envelopes;
	// either way the bookkeeping below runs (the idle tracker, the watchdog, the throttle window).
	wire, split, err := m.sendSplit(ac, kind, payload, limit)
	if err != nil {
		return 0, 0, err
	}
	framing = splitFraming(ac)
	if !split {
		// DESIGN19 LOSSY-1 (fec.go): a Data message as SeqData on a carrier with fec.
		wire, framing, split = sendFEC(ac, kind, payload)
	}
	if !split {
		if len(payload)+ac.codec.Overhead() > limit {
			// The envelope takes the fallback path whatever its padding, so
			// pad it as usual rather than reveal its exact length there.
			limit = cuventransport.MaxDatagramSize
		}
		eligible := kind == cuventransport.Data && isWireGuardTransportData(payload)
		if sw, ok := ac.conn.(sealedWriter); ok && kind == cuventransport.Data {
			if headroom := sw.sealHeadroom(); headroom >= 0 {
				// H1/H6 (hotpath.go): sealed once, with the carrier's framing room in front; nothing copies it after.
				buf, err := ac.codec.SealLimitHeadroom(headroom, cuventransport.ClientToServer, kind, payload, limit)
				if err != nil {
					return 0, 0, err
				}
				if err := sw.writeSealed(buf, headroom, eligible, tag); err != nil {
					return 0, 0, err
				}
				return m.sentFramed(kind, payload, len(buf)-headroom, ac.codec.Overhead(), copied)
			}
		}
		if cuventransport.ReliableUnpadded() && kind == cuventransport.Data && len(payload) > cuventransport.ReliableMin() {
			// R21 loss-8, held (cuventransport/reliable_unpadded.go, off by default): on a backlogged reliable
			// stream the packets are full whatever the envelope's padding, so it is sealed at its own size. Only a
			// carrier whose upload goes as capsules reports a backlog: the lab's reliable-carriage switch.
			if b, ok := ac.conn.(interface{ streamBacklogged() bool }); ok && b.streamBacklogged() {
				limit = len(payload) + ac.codec.Overhead()
			}
		}
		envelope, err := ac.codec.SealLimit(cuventransport.ClientToServer, kind, payload, limit)
		if err != nil {
			return 0, 0, err
		}
		// Only inner WireGuard data may use the HTTP/3 carrier's datagram
		// congestion-control bypass (D15-I14, the rule agreed with agile): a Data
		// envelope whose WireGuard message is transport data with content (type
		// 4, more than 32 bytes). Keepalives (the keepers' included), handshakes,
		// probes, cover, capsules, split pieces and stream frames stay under the window.
		// R18 reliable carriage (reliable.go): a Data message longer than ReliableMinMessage rides the request stream
		// of a carrier granted rc; everything else (bare ACKs, probes, keepalives) stays a DATAGRAM.
		if rw, ok := ac.conn.(reliableWriter); ok && kind == cuventransport.Data && len(payload) > cuventransport.ReliableMin() &&
			rw.writeReliable(envelope, tag) {
			return m.sentFramed(kind, payload, len(envelope), ac.codec.Overhead(), copied)
		}
		write := ac.conn.writePacket
		if w, ok := ac.conn.(bypassEligibleWriter); ok && eligible {
			write = w.writeBypassEligible
		}
		if w, ok := ac.conn.(taggedWriter); ok && tag != (sendq.Tag{}) {
			write = func(envelope []byte) error { return w.writeTagged(envelope, eligible, tag) }
		}
		if err := write(envelope); err != nil {
			return 0, 0, err
		}
		wire, framing = len(envelope), ac.codec.Overhead()
	}
	return m.sentFramed(kind, payload, wire, framing, copied)
}

// sentFramed is sendFramed's bookkeeping after a send: the idle tracker, the watchdog, the throttle window. A copy
// (copied) is not inner activity.
func (m *carrierManager) sentFramed(kind cuventransport.Kind, payload []byte, wire, framing int, copied bool) (int, int, error) {
	now := time.Now()
	m.lastAct.Store(now.UnixNano())
	censusSend(censusEnvelope(kind, payload))
	if kind == cuventransport.Data && isWireGuardKeepalive(payload) {
		m.idle.noteBeat() // idle.go: what refreshes with the keepalive
	}
	if kind != cuventransport.Data || !isWireGuardKeepalive(payload) {
		// A keepalive is never answered, so it cannot show a dead path.
		m.watchdog.NoteSend()
	}
	// Local idle (COST-5a): while no inner packet crosses, no throttle window is armed.
	inner := !copied && kind == cuventransport.Data && isWireGuardTransportData(payload)
	active := m.idle.noteSend(now, inner)
	if inner {
		m.touchProbeDemand(now) // 断网快速恢复 (outage_recover.go): at most once a second
	}
	if active && !m.sendSeen.Load() && m.sendSeen.CompareAndSwap(false, true) {
		post(m.throttle)
	}
	return wire, framing, nil
}

// censusEnvelope names an envelope for the idle-send census (census_sim.go).
func censusEnvelope(kind cuventransport.Kind, payload []byte) string {
	switch {
	case kind == cuventransport.Probe:
		return "probe"
	case kind == cuventransport.ProbeAck:
		return "probe-ack"
	case kind != cuventransport.Data:
		return "envelope-other"
	case isWireGuardKeepalive(payload):
		return "wg-keepalive"
	case isWireGuardTransportData(payload):
		return "wg-data"
	case isWireGuardInitiation(payload):
		return "wg-handshake"
	}
	return "wg-other"
}

// isWireGuardTransportData reports a WireGuard transport message with content
// (type 4, longer than a keepalive).
func isWireGuardTransportData(message []byte) bool {
	return len(message) > device.MessageKeepaliveSize && binary.LittleEndian.Uint32(message) == device.MessageTransportType
}

// isWireGuardKeepalive reports a WireGuard transport message without payload:
// the type, receiver index and counter, and the empty payload's tag.
func isWireGuardKeepalive(message []byte) bool {
	return len(message) == device.MessageKeepaliveSize && binary.LittleEndian.Uint32(message) == device.MessageTransportType
}

// sendWireGuard sends WireGuard messages from the bind on the current
// carrier; without one they are dropped.
func (m *carrierManager) sendWireGuard(buffers [][]byte) { m.sendWireGuardTagged(buffers, nil) }

// sendWireGuardTagged is sendWireGuard with each message's inner-flow tag (flow_sched.go); tags may be nil.
func (m *carrierManager) sendWireGuardTagged(buffers [][]byte, tags []sendq.Tag) {
	if len(buffers) > 1 && hotBatchWake.Load() {
		// H5 (COST-3 stage A): one writer wake for the whole batch. Never waits for a batch to fill: the bind
		// hands over what wireguard-go has now.
		if ac := m.current.Load(); ac != nil {
			if bw, ok := ac.conn.(batchWriter); ok && bw.holdWake() {
				defer bw.releaseWake()
			}
		}
	}
	for i, data := range buffers {
		if m.hibernateHoldMessage(data) { // R18 prototype: no carrier while hibernated
			continue
		}
		if m.obf.holdData(data) {
			continue
		}
		var tag sendq.Tag
		if i < len(tags) {
			tag = tags[i]
		}
		if isWireGuardInitiation(data) {
			m.sendInitiation(data, tag) // initiation_guard.go
			continue
		}
		m.sendDataTagged(data, tag)
	}
}

// sendData implements coverLink: it seals payload with the carrier current
// at the call and drops it without one.
func (m *carrierManager) sendData(payload []byte) { m.sendDataTagged(payload, sendq.Tag{}) }

func (m *carrierManager) sendDataTagged(payload []byte, tag sendq.Tag) {
	ac := m.current.Load()
	if ac == nil && gapHoldOn.Load() && !m.isClosed() && m.gap.hold(payload, tag, time.Now()) {
		// Held for the next carrier (gap_hold.go). A carrier installed since the Load may have flushed already: send
		// what is held on it now.
		if ac := m.current.Load(); ac != nil {
			m.flushGapHold(ac)
		}
		return
	}
	m.sendDataOn(ac, payload, tag)
}

// sendDataOn is sendDataTagged on ac.
func (m *carrierManager) sendDataOn(ac *activeCarrier, payload []byte, tag sendq.Tag) {
	if hibDebug && len(payload) >= 4 {
		dbg("%p wg out type=%d len=%d ac=%p", m, payload[0], len(payload), ac)
	}
	wire, framing, err := m.sendFramedTagged(ac, cuventransport.Data, payload, tag)
	if err != nil {
		return
	}
	m.paddingSent.Add(int64(wire - len(payload) - framing))
	m.obf.sentData(wire-framing+coverOverhead, payload) // the ledger books wire - len - coverOverhead as padding
}

func (m *carrierManager) sendCover(body []byte, dataLen int) (int, bool) {
	ac := m.current.Load()
	if ac == nil {
		return 0, false
	}
	asData := max(dataLen, len(body))
	if ac.fec != nil && ac.fec.SendCover(asData) {
		// P6: numbered as a Data message of its size would be (cuventransport/fec_cover.go)
		now := time.Now()
		m.lastAct.Store(now.UnixNano())
		m.idle.noteSend(now, false)
		return asData + envelopeOverhead + cuventransport.SeqDataHeader, true
	}
	envelope, err := ac.codec.SealCover(cuventransport.ClientToServer, body, dataLen, ac.conn.maxEnvelope())
	if err != nil {
		return 0, false
	}
	write := ac.conn.writeCover
	if w, ok := ac.conn.(interface{ writeCoverAs([]byte, int) bool }); ok {
		// P6: the path a data envelope of its size takes (cuventransport/reliable_carriage.go)
		write = func(e []byte) bool { return w.writeCoverAs(e, asData) }
	}
	if !write(envelope) {
		return 0, false
	}
	now := time.Now()
	m.lastAct.Store(now.UnixNano())
	m.idle.noteSend(now, false) // Counted in IdlePacketsSent while idle; never inner, so it arms no throttle window.
	return len(envelope), true
}

func (m *carrierManager) maxDataLen() int {
	if ac := m.current.Load(); ac != nil {
		return max(ac.conn.maxEnvelope()-ac.codec.Overhead(), 0)
	}
	return 0
}

func (m *carrierManager) stats() carrierStats {
	if ac := m.current.Load(); ac != nil {
		return ac.conn.stats()
	}
	return carrierStats{}
}

func (m *carrierManager) carrier() Carrier {
	if ac := m.current.Load(); ac != nil {
		return ac.conn.kind()
	}
	return CarrierNone
}

// innerIdle implements coverLink: COST-5a's local idle.
func (m *carrierManager) innerIdle() bool { return m.idle.idle(time.Now()) }

func (m *carrierManager) relayCoverLevel() cover.Level {
	if m.current.Load() == nil {
		return cover.Off
	}
	return cover.Level(m.coverLevel.Load())
}

func (m *carrierManager) lastActivity() time.Time {
	if at := m.lastAct.Load(); at != 0 {
		return time.Unix(0, at)
	}
	return time.Time{}
}

func (m *carrierManager) keepalive() {
	if f := m.peerKeepalive.Load(); f != nil {
		(*f)()
	}
}

var _ coverLink = (*carrierManager)(nil)

// probeOn sends probes on ac every 350 ms until one is acknowledged.
func (m *carrierManager) probeOn(ctx context.Context, ac *activeCarrier) error {
	token, ack, done := m.newProbeWaiter()
	defer done()
	return m.awaitProbe(ctx, ac, token, ack, false)
}

// newProbeWaiter registers a fresh probe token; done unregisters it.
func (m *carrierManager) newProbeWaiter() (token [cuventransport.TokenSize]byte, ack chan struct{}, done func()) {
	_, _ = rand.Read(token[:]) // crypto/rand.Read never returns an error.
	ack = make(chan struct{})
	m.waitMu.Lock()
	m.waiters[token] = ack
	m.waitMu.Unlock()
	return token, ack, func() {
		m.waitMu.Lock()
		delete(m.waiters, token)
		m.waitMu.Unlock()
	}
}

// awaitProbe waits for the acknowledgment of token on ac, sending the probe
// every 350 ms; sent means the first one already went out (early probe).
func (m *carrierManager) awaitProbe(ctx context.Context, ac *activeCarrier, token [cuventransport.TokenSize]byte,
	ack chan struct{}, sent bool) error {
	retry := time.NewTicker(350 * time.Millisecond)
	defer retry.Stop()
	for {
		if sent {
			sent = false
		} else if _, err := m.send(ac, cuventransport.Probe, token[:]); errors.Is(err, net.ErrClosed) || errors.Is(err, errNoCarrier) {
			return fmt.Errorf("Cuven relay probe: %w", err)
		}
		select {
		case <-ack:
			return nil
		case <-ac.conn.done():
			return fmt.Errorf("Cuven relay probe: %w", errRelayClosed)
		case <-ctx.Done():
			return fmt.Errorf("Cuven relay probe: %w", ctx.Err())
		case <-retry.C:
		}
	}
}

// probe probes the current carrier.
func (m *carrierManager) probe(ctx context.Context) error {
	ac := m.current.Load()
	if ac == nil {
		return fmt.Errorf("Cuven relay probe: %w", errNoCarrier)
	}
	return m.probeOn(ctx, ac)
}

// sendProbe sends one probe whose acknowledgment matches no waiter.
func (m *carrierManager) sendProbe() {
	var token [cuventransport.TokenSize]byte
	_, _ = rand.Read(token[:])
	_, _ = m.send(m.current.Load(), cuventransport.Probe, token[:])
}

// install makes ac the current carrier and retires the previous one.
func (m *carrierManager) install(ac *activeCarrier, reason swapReason) {
	if m.isClosed() {
		// The tunnel closed while the carrier was connecting.
		_ = ac.conn.Close()
		return
	}
	kind := ac.conn.kind()
	if wired, ok := ac.conn.(interface{ setWriteErrorHandler(func()) }); ok {
		wired.setWriteErrorHandler(m.watchdog.Kick)
	}
	stats := ac.conn.stats()
	if stats.srtt > 0 {
		m.lastSRTT.Store(int64(stats.srtt))
	}
	if stats.keyExchange != 0 {
		m.curve.Store(uint32(stats.keyExchange))
	}
	m.coverLevel.Store(uint32(clampLevel(ac.conn.relayFeatures().CoverLevel)))
	m.learnAlternates(ac.conn.relayFeatures()) // 备用服务器地址, delivered inside the tunnel (alternates.go)
	m.noteChange()
	m.freshAt.Store(time.Now().UnixNano())
	m.installedAt.Store(time.Now().UnixNano())
	// The next send arms a throttle window on the new carrier: a QUIC
	// carrier that follows TCP must not inherit the flag TCP's sends left.
	m.sendSeen.Store(false)
	// Only a TCP A/B or move the throttle controller chose keeps the shadow's episode (swapTrial).
	if reason != swapTrial {
		m.shadow.drop()
	}
	ac.installed = time.Now()
	if q, ok := ac.conn.(fairQueuer); ok {
		q.setFairQueue(m.flowFair)
	}
	old := m.current.Swap(ac)
	if m.isClosed() && m.current.CompareAndSwap(ac, nil) {
		// shutdown ran meanwhile and missed the new carrier.
		m.retire(ac, 0)
	}
	m.flushGapHold(ac) // data sent while there was no carrier (gap_hold.go), before anything the install sends
	previous := m.lastKind
	if old != nil {
		previous = old.conn.kind()
		m.retire(old, retireDelay)
	}
	m.lastKind = kind
	switch reason {
	case swapFirst:
		m.obf.carrierUp(false)
	case swapReconnect, swapTrial:
		m.reconnects.Add(1)
		m.obf.carrierUp(true)
	case swapPreference:
		m.obf.carrierUp(true)
	}
	if reason != swapFirst && previous == CarrierHTTPS3 && kind == CarrierTCP {
		m.fallbacks.Add(1)
	}
	if reason != swapFirst {
		m.keepalive()
		// A pending handshake initiation may have gone out on the old carrier: resend it unless the keepalive just
		// made WireGuard send a new one here (a copy beside it could trip the server's 20 ms initiation flood limit
		// and leave the new one unanswered for 5 s). The first carrier's request flight already carries an
		// initiation held without one (opening.go).
		m.carrierMoved()
	}
}

func clampLevel(level int) cover.Level {
	return cover.Level(min(max(level, 0), cuventransport.MaxCoverLevel))
}

// retire moves ac's counters to the retired totals and closes it after
// delay; the counters it gathers meanwhile are added at close.
func (m *carrierManager) retire(ac *activeCarrier, delay time.Duration) {
	m.retiredMu.Lock()
	ac.retired = ac.totals()
	m.retired.packets += ac.retired.packets
	m.retired.sent += ac.retired.sent
	m.retired.received += ac.retired.received
	m.retired.capsules += ac.retired.capsules
	m.retired.capsuleDrops += ac.retired.capsuleDrops
	m.retired.datagrams += ac.retired.datagrams
	m.retiredMu.Unlock()
	finish := func() {
		final := ac.totals()
		_ = ac.conn.Close()
		m.retiredMu.Lock()
		m.retired.packets += final.packets - min(final.packets, ac.retired.packets)
		m.retired.sent += final.sent - min(final.sent, ac.retired.sent)
		m.retired.received += final.received - min(final.received, ac.retired.received)
		m.retired.capsules += final.capsules - min(final.capsules, ac.retired.capsules)
		m.retired.capsuleDrops += final.capsuleDrops - min(final.capsuleDrops, ac.retired.capsuleDrops)
		m.retired.datagrams += final.datagrams - min(final.datagrams, ac.retired.datagrams)
		m.retiredMu.Unlock()
	}
	select {
	case <-ac.conn.done():
		finish()
		return
	default:
	}
	if delay <= 0 {
		finish()
		return
	}
	time.AfterFunc(delay, finish)
}

// networkChanged implements Tunnel.NetworkChanged.
func (m *carrierManager) networkChanged(h netpath.Hint) bool {
	if m.failed.Load() || m.isClosed() {
		return false
	}
	old := m.currentHint()
	known := m.hintKnown.Swap(true)
	m.hint.Store(&h)
	if ac := m.current.Load(); ac != nil && ac.fec != nil {
		ac.fec.SetConstrained(h.Constrained()) // LOSSY-1: Low Data Mode goes in the next loss report (fec.go)
	}
	if !h.Available {
		m.watchdog.Pause()
		return true
	}
	m.watchdog.Resume()
	if !m.reachable(h) {
		return false
	}
	// outage_recover.go: one probe when the OS says the path may be back or new, not on every update. A hint that
	// only changed cost or family flags (constrained, expensive, IPv6 appearing) says nothing about the path, and
	// answering each with a packet would let whoever can cause such updates draw probes. The previous hint counts
	// when it was unavailable: unavailable hints are stored above, so a Wi-Fi that returns after an outage has the
	// old interface and network names and would otherwise look unchanged.
	if known && (!old.Available || !old.SameInterface(h) || old.Network != h.Network) {
		m.probePathEvent()
	}
	if known && old.SameInterface(h) {
		if old.Network != h.Network {
			// Another network on the same interface (such as a Wi-Fi switch that keeps en0): the carrier stays,
			// but what was measured belongs to the old network (networkSwitched). As on an interface change, the
			// new network starts unimpaired.
			m.caches.memory.setImpaired(h.Key(), false)
			post(m.switchCh)
		}
		// Otherwise only cost or family flags changed.
		return true
	}
	if old.Key() != h.Key() {
		m.caches.memory.setImpaired(h.Key(), false)
		m.recallChoice(h.Key())
	}
	if cancel := m.raceCancel.Load(); cancel != nil {
		(*cancel)()
	}
	post(m.netCh)
	return true
}

// reachable reports whether h can reach the relay address in use or, for a
// host name, any address it resolved to.
func (m *carrierManager) reachable(h netpath.Hint) bool {
	m.endpointsMu.Lock()
	defer m.endpointsMu.Unlock()
	if h.Supports(m.endpoint.Addr()) {
		return true
	}
	for _, endpoint := range m.endpoints {
		if h.Supports(endpoint.Addr()) {
			return true
		}
	}
	return false
}

func (m *carrierManager) isClosed() bool {
	select {
	case <-m.closing:
		return true
	default:
		return false
	}
}

// shutdown closes every carrier.
func (m *carrierManager) shutdown() {
	m.close.Do(func() {
		close(m.closing)
		m.watchdog.Stop()
		m.stopInitiationGuard()
		if ac := m.current.Swap(nil); ac != nil {
			m.retire(ac, 0)
		}
		// Drop Peer.SendKeepalive: it holds the *device.Peer, whose queues
		// carry wireguard-go finalizers bound to the device. The device
		// reaches this manager through its bind, so keeping the Peer here
		// makes each finalizer's object reachable from its own fn: the
		// finalizers never run and the device, this manager and the Tunnel
		// are never freed (TestTunnelCollectedAfterClose).
		m.peerKeepalive.Store(nil)
		m.hib.setKeepalive.Store(nil) // the same cycle through dev (carriers_hibernate.go)
	})
}

// wireTotals returns the cumulative bytes of every carrier and the current
// carrier's RTT.
func (m *carrierManager) wireTotals() (sent, received uint64, srtt, minRTT time.Duration) {
	m.retiredMu.Lock()
	sent, received = m.retired.sent, m.retired.received
	m.retiredMu.Unlock()
	if ac := m.current.Load(); ac != nil {
		stats := ac.conn.stats()
		sent += stats.bytesSent
		received += stats.bytesReceived
		srtt, minRTT = stats.srtt, stats.minRTT
	}
	return monotonic(&m.floors.sent, sent), monotonic(&m.floors.received, received), srtt, minRTT
}

// capsuleTotals returns the data envelopes sent as DATAGRAM capsules, those
// dropped (no window, or over the backlog bound), and those sent as QUIC
// DATAGRAMs, cumulative across carrier swaps.
func (m *carrierManager) capsuleTotals() (capsules, drops, datagrams uint64) {
	m.retiredMu.Lock()
	capsules, drops, datagrams = m.retired.capsules, m.retired.capsuleDrops, m.retired.datagrams
	m.retiredMu.Unlock()
	if ac := m.current.Load(); ac != nil {
		stats := ac.conn.stats()
		capsules += stats.capsules
		drops += stats.capsuleDrops
		datagrams += stats.datagrams
	}
	// Monotonic across a swap, as wireTotals is.
	return monotonic(&m.floors.capsules, capsules), monotonic(&m.floors.capsuleDrops, drops),
		monotonic(&m.floors.datagrams, datagrams)
}

func (m *carrierManager) keyExchange() tls.CurveID {
	if ac := m.current.Load(); ac != nil {
		if curve := ac.conn.stats().keyExchange; curve != 0 {
			return curve
		}
	}
	return tls.CurveID(m.curve.Load())
}

// jitter returns d scaled by a uniform factor in [0.75, 1.25].
func jitter(d time.Duration) time.Duration {
	var random [8]byte
	_, _ = rand.Read(random[:])
	f := 0.75 + 0.5*float64(binary.LittleEndian.Uint64(random[:])>>11)/float64(1<<53)
	return time.Duration(float64(d) * f)
}

// maxAttemptsPerMinute caps the failed carrier races a tunnel starts in any minute (C1/C3/I11: no retry storms).
// The reconnect backoff (0, 250 ms … 4 s, jittered) reaches six races in about 8 s; past that, and whatever resets
// the backoff (a flapping network, an upgrade, a redial), the next race waits until the oldest failure of the minute
// ages out. A race that connects gives its slot back: connections that die young are the storm guard's (recover).
const maxAttemptsPerMinute = 6

// attemptLimiter is a sliding one-minute window of race start times.
type attemptLimiter struct {
	mu     sync.Mutex
	starts []time.Time
}

// reserve records a race starting at now, or reports how long to wait before one may start (and records nothing).
func (l *attemptLimiter) reserve(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := l.starts[:0]
	for _, t := range l.starts {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	l.starts = keep
	if len(l.starts) >= maxAttemptsPerMinute {
		return time.Minute - now.Sub(l.starts[0])
	}
	l.starts = append(l.starts, now)
	return 0
}

// refund takes back the race that started at start (it connected).
func (l *attemptLimiter) refund(start time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := slices.Index(l.starts, start); i >= 0 {
		l.starts = slices.Delete(l.starts, i, i+1)
	}
}

// wait blocks until a race may start and records it, returning its start (for refund), or returns ctx's error.
func (l *attemptLimiter) wait(ctx context.Context) (time.Time, error) {
	for {
		now := time.Now()
		d := l.reserve(now)
		if d <= 0 {
			return now, nil
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return time.Time{}, ctx.Err()
		case <-t.C:
		}
	}
}

// noteStall applies the IP-freeze rule to a confirmed stall of ac (handleStall): a young connection that received a
// freeze's worth of bytes counts as a freeze on the relay address; a sustained one clears the address's record.
func (m *carrierManager) noteStall(ac *activeCarrier, now time.Time) {
	addr := m.currentEndpoint().Addr()
	network := ac.path.Key()
	st := ac.conn.stats()
	age := now.Sub(ac.installed)
	switch {
	case age >= 0 && age < freezeWithin && st.bytesReceived >= freezeMinBytes && st.bytesReceived <= freezeMaxBytes:
		if m.caches.memory.noteFreeze(network, addr, ac.conn.kind(), now) {
			m.ipBlocked.Store(true)
		}
	case age >= sustainedAge && st.bytesReceived >= sustainedBytes:
		m.caches.memory.clearFreezes(network, addr)
		m.ipBlocked.Store(false)
	}
}

// ServerIPLikelyBlocked reports whether the relay's current address froze repeatedly on this network (the IP-freeze
// rule): two carriers, or three times within 10 minutes. The mark lasts an hour unless a sustained connection to the
// address clears it first, and a carrier that is now carrying a sustained flow clears it here. For the app's
// diagnosis: "the server's IP is likely blocked on this network".
func (t *Tunnel) ServerIPLikelyBlocked() bool {
	if t == nil || t.mgr == nil {
		return false
	}
	m := t.mgr
	if ac := m.current.Load(); ac != nil {
		if st := ac.conn.stats(); time.Since(ac.installed) >= sustainedAge && st.bytesReceived >= sustainedBytes {
			m.caches.memory.clearFreezes(ac.path.Key(), m.currentEndpoint().Addr())
			m.ipBlocked.Store(false)
			return false
		}
	}
	if !m.ipBlocked.Load() {
		return false
	}
	ac := m.current.Load()
	network := m.currentHint().Key()
	if ac != nil {
		network = ac.path.Key()
	}
	return m.caches.memory.blocked(network, m.currentEndpoint().Addr(), time.Now())
}

// freezeOrder puts the addresses that froze recently on network last, so the next race tries the relay's other
// addresses first (stable otherwise).
func (m *carrierManager) freezeOrder(network string, candidates []netip.AddrPort) []netip.AddrPort {
	now := time.Now()
	slices.SortStableFunc(candidates, func(a, b netip.AddrPort) int {
		fa, fb := m.caches.memory.frozen(network, a.Addr(), now), m.caches.memory.frozen(network, b.Addr(), now)
		switch {
		case fa == fb:
			return 0
		case fb:
			return -1
		}
		return 1
	})
	return candidates
}
