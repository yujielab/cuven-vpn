package cuventransport

import (
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/internal/fec"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// Loss repair for UDP-TERM's terminated flows (solomon-udpterm-eval; off by default). It is R18 Rome's udpfec
// (rome_udpfec.go, docs/research/R18-rome-udpfec.md) on Solomon's side, both ends:
//
//   - A terminated flow's datagram goes plain, exactly as without the switch, until this side's own QUIC connection
//     has lost at least 3 packets that are at least 0.1 % of those sent (the gate). A clean path pays nothing: no
//     sequence number, no repair, no report.
//   - Once the gate is on, each datagram is an FEC message, numbered and repaired by an FECSession (Solomon's LOSSY-1
//     codec, the sliding-window RLC of internal/fec, with UDPTermFECLevels), and one NACK-driven resend while young.
//     The gate seeds the level from the loss it measured, and turns off after 60 s without a loss.
//   - A message is the flow ID plus one as a varint, then the UDP payload. A message over the room is split into
//     at most rome.MaxFragments even pieces (rome.Fragments: varint 0 marks a piece), each numbered and repaired.
//
// The wire (the envelope kinds that carry an FEC body, the negotiation) is UDP-TERM's; this file needs from it only
// the port below. The receiving side takes FEC envelopes as soon as it has offered the feature, since datagrams can
// overtake the settings that accept it; the sending side sends through FEC once the peer accepted (Accept).
//
// CUVEN_R18_UDPFEC: "1" turns it on, "always" holds the gate on (A/B only). Each end reads its own.

// UDPTermFECSwitch is CUVEN_R18_UDPFEC as read at start ("" when off).
var UDPTermFECSwitch = os.Getenv("CUVEN_R18_UDPFEC")

// UDPTermFECOn reports whether this side offers and uses UDP-TERM loss repair.
func UDPTermFECOn() bool { return UDPTermFECSwitch == "1" || UDPTermFECSwitch == "always" }

// UDPTermFECLevels is the level table (both ends): Rome's table A (R18, UDP lab: +5 % inner QUIC goodput at 10 %
// loss over the default, equal at 3 %).
var UDPTermFECLevels = []fec.Level{
	{MaxLoss: 0.001},
	{MaxLoss: 0.015, Step: 32, Repairs: 2},
	{MaxLoss: 0.04, Step: 16, Repairs: 2},
	{MaxLoss: 0.08, Step: 16, Repairs: 3},
	{MaxLoss: 1, Step: 8, Repairs: 2},
}

// UDPTermFECLevelsSplit is UDPTermFECLevels with the denser top row, for a sender whose payloads are mostly split (a
// split payload is lost when any piece is).
var UDPTermFECLevelsSplit = []fec.Level{
	{MaxLoss: 0.001},
	{MaxLoss: 0.015, Step: 32, Repairs: 2},
	{MaxLoss: 0.04, Step: 16, Repairs: 2},
	{MaxLoss: 0.08, Step: 16, Repairs: 3},
	{MaxLoss: 1, Step: 8, Repairs: 3},
}

// UDPTermFECPort is the carrier session as UDP-TERM's loss repair sees it.
type UDPTermFECPort interface {
	// SendFEC sends body as an FEC envelope of kind (SeqData or Repair) on the session's datagrams. It returns
	// ErrFECRefused when the local queue refused it, another error when nothing was sent (too large: the caller
	// then sends the payload plain).
	SendFEC(kind Kind, body []byte) error
	// BodyRoom is the largest FEC body one datagram carries now.
	BodyRoom() int
	// RTT returns the connection's smoothed and minimum round trip time (0 when unknown).
	RTT() (srtt, minRTT time.Duration)
	// Packets returns the connection's QUIC packets sent and declared lost so far (the gate's input).
	Packets() (sent, lost uint64)
}

// UDPTermFECCounters are a side's UDP-TERM loss-repair counters (the relay sums them across sessions).
type UDPTermFECCounters struct {
	FECCounters
	GateOns atomic.Uint64 // gates turned on
	Split   atomic.Uint64 // payloads sent in pieces
	Sent    atomic.Uint64 // payloads sent through FEC
}

// UDPTermFEC is one side of one carrier session's UDP-TERM loss repair. Safe for concurrent use.
type UDPTermFEC struct {
	port     UDPTermFECPort
	s        *FECSession
	gate     *udpFECGate
	counters *UDPTermFECCounters
	accepted atomic.Bool

	fragID atomic.Uint32
	// txMu orders the sender (buf, share, dense) and is taken before the FECSession's lock; rxMu guards reasm and is
	// taken under it (Receive delivers with the session locked).
	txMu  sync.Mutex
	share float64
	dense bool
	buf   []byte
	rxMu  sync.Mutex
	reasm rome.Reassembler
}

// NewUDPTermFEC returns a session's loss repair over port; limiter bounds the sessions holding codec memory (nil:
// none), counters may be nil.
func NewUDPTermFEC(port UDPTermFECPort, limiter FECLimiter, counters *UDPTermFECCounters) *UDPTermFEC {
	if counters == nil {
		counters = &UDPTermFECCounters{}
	}
	f := &UDPTermFEC{port: port, counters: counters}
	f.s = NewFECSession(udpFECSessionPort{port}, limiter, &counters.FECCounters, false)
	f.s.SetLevelTable(UDPTermFECLevels)
	f.gate = newUDPFECGate(port.Packets, UDPTermFECSwitch == "always")
	f.gate.onLoss = f.s.SeedLoss
	f.gate.ons = &counters.GateOns
	return f
}

// Accept starts sending through FEC: the peer took the feature up.
func (f *UDPTermFEC) Accept() { f.accepted.Store(true) }

// Close frees the session's codec memory.
func (f *UDPTermFEC) Close() { f.s.Close() }

// Level is the current repair level (0: none).
func (f *UDPTermFEC) Level() int { return f.s.Level() }

// GateOn reports whether payloads go through FEC now.
func (f *UDPTermFEC) GateOn() bool { return f.gate.On() }

// udpFECMessageRoom is the largest message in one SeqData body at a body room of bodyRoom.
func udpFECMessageRoom(bodyRoom int) int {
	return min(min(bodyRoom, MaxPayloadSize)-SeqDataHeader, fec.MaxProtected)
}

// Send sends one flow's datagram through FEC; false when the caller must send it plain (not accepted, the gate off,
// or too large even split).
func (f *UDPTermFEC) Send(flow uint64, payload []byte) bool {
	if f == nil || !f.accepted.Load() || !f.gate.On() {
		return false
	}
	f.txMu.Lock()
	defer f.txMu.Unlock()
	f.buf = append(quicvarint.Append(f.buf[:0], flow+1), payload...)
	msg := f.buf
	room := udpFECMessageRoom(f.port.BodyRoom())
	if len(msg) <= room {
		f.noteLocked(false)
		ok := f.s.Send(msg) // done with msg when it returns
		if ok {
			f.counters.Sent.Add(1)
		}
		return ok
	}
	pieces := rome.Fragments(msg, uint16(f.fragID.Add(1)), room)
	if pieces == nil {
		return false
	}
	f.noteLocked(true)
	f.counters.Split.Add(1)
	f.counters.Sent.Add(1)
	for _, p := range pieces {
		if !f.s.Send(p) {
			return true // the room shrank under us: this payload is lost, as UDP may be
		}
	}
	return true
}

// The split share's smoothing and the hysteresis of the table switch (Rome's).
const (
	udpFECSplitGain  = 1.0 / 64
	udpFECDenseAbove = 0.3
	udpFECLeanBelow  = 0.1
)

func (f *UDPTermFEC) noteLocked(split bool) {
	x := 0.0
	if split {
		x = 1
	}
	f.share += (x - f.share) * udpFECSplitGain
	switch {
	case !f.dense && f.share > udpFECDenseAbove:
		f.dense = true
		f.s.SetLevelTable(UDPTermFECLevelsSplit)
	case f.dense && f.share < udpFECLeanBelow:
		f.dense = false
		f.s.SetLevelTable(UDPTermFECLevels)
	}
}

// Receive takes an FEC envelope's body (kind SeqData or Repair) and hands every datagram it yields to deliver.
// Malformed messages are dropped.
func (f *UDPTermFEC) Receive(kind Kind, body []byte, deliver func(flow uint64, payload []byte)) {
	if f == nil {
		return
	}
	f.s.Receive(kind, body, func(msg []byte) { f.message(msg, deliver) })
}

func (f *UDPTermFEC) message(msg []byte, deliver func(flow uint64, payload []byte)) {
	id, n, err := quicvarint.Parse(msg)
	if err != nil {
		return
	}
	if id == rome.FECFragFlowID {
		f.rxMu.Lock()
		whole, err := f.reasm.Add(msg[n:])
		f.rxMu.Unlock()
		if err != nil || whole == nil {
			return
		}
		if id, n, err = quicvarint.Parse(whole); err != nil || id == rome.FECFragFlowID {
			return
		}
		msg = whole
	}
	deliver(id-1, msg[n:])
}

// udpFECSessionPort is a UDPTermFECPort as the FECSession sees it (FECSession takes v3Overhead off its Room).
type udpFECSessionPort struct{ p UDPTermFECPort }

func (p udpFECSessionPort) SendFEC(kind Kind, b []byte) error { return p.p.SendFEC(kind, b) }
func (p udpFECSessionPort) Room() int                         { return p.p.BodyRoom() + v3Overhead }
func (p udpFECSessionPort) RTT() (time.Duration, time.Duration) {
	return p.p.RTT()
}
func (p udpFECSessionPort) NoteFEC(int) {}

// udpFECGate is RomeFECGate (rome_udpfec.go) for UDP-TERM: on at udpFECGateMinLost lost packets that are also
// udpFECGateRate of those sent since its window began, off after udpFECGateQuiet without a loss.
type udpFECGate struct {
	stats  func() (sent, lost uint64) // nil: always on
	onLoss func(loss float64)
	ons    *atomic.Uint64

	mu           sync.Mutex
	have, on     bool
	at, lastLoss time.Time
	sent0, lost0 uint64
	prevLost     uint64
}

const (
	udpFECGateMinLost = 3
	udpFECGateRate    = 0.001
	udpFECGateWindow  = 4096
	udpFECGateQuiet   = 60 * time.Second
	udpFECGateEvery   = 20 * time.Millisecond
)

func newUDPFECGate(stats func() (sent, lost uint64), always bool) *udpFECGate {
	if always {
		stats = nil
	}
	return &udpFECGate{stats: stats}
}

func (g *udpFECGate) On() bool {
	if g.stats == nil {
		return true
	}
	on, seed := g.sample()
	if seed > 0 && g.onLoss != nil {
		g.onLoss(seed)
	}
	return on
}

func (g *udpFECGate) sample() (on bool, seed float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if g.have && now.Sub(g.at) < udpFECGateEvery {
		return g.on, 0
	}
	sent, lost := g.stats()
	g.at = now
	if !g.have {
		g.have, g.sent0, g.lost0, g.prevLost = true, sent, lost, lost
		return g.on, 0
	}
	if lost > g.prevLost {
		g.prevLost = lost
		if g.on {
			g.lastLoss = now
		} else if dl, ds := lost-g.lost0, sent-g.sent0; dl >= udpFECGateMinLost && float64(dl) >= udpFECGateRate*float64(ds) {
			g.on, g.lastLoss = true, now
			seed = float64(dl) / float64(max(ds, 1))
			if g.ons != nil {
				g.ons.Add(1)
			}
		}
	}
	if sent-g.sent0 > udpFECGateWindow {
		g.sent0, g.lost0 = sent, lost
	}
	if g.on && now.Sub(g.lastLoss) > udpFECGateQuiet {
		g.on = false
	}
	return g.on, seed
}
