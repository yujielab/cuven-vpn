package cuventransport

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/fec"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The R18 experiment udpfec, relay side (exp:udpfec via -rome-exp, off by default; core/romeclient/udpfec.go has
// the design): with the switch on, the relay offers ROME_SETTINGS UDP_FEC=1, gives every carrier Q session stream
// with HTTP Datagrams an FECSession that takes the client's envelopes at once, and sends its own UDP payloads
// through it once the client's ROME_SETTINGS took the offer up. The FECSession, its encoder and decoder are
// Solomon's (fec_session.go), unchanged; a relay bounds the sessions holding codec memory with romeFECSlots.

const romeExpUDPFEC = "udpfec"

// romeExpFECSparse is udpfec's sparse real-time repair (fec_sparse.go), both ends.
const romeExpFECSparse = "udpfec-sparse"

// romeFECSlots bounds the Rome sessions holding FEC codec memory at once (about 180 KB each while in use).
var romeFECSlots = NewFECSlots(1024)

// RomeFECCounters are the relay's udpfec counters across its Rome sessions.
var RomeFECCounters FECCounters

// RomeFECLevels is udpfec's level table (both ends; lead-approved 2026-12-08 after the UDP lab's table A, n=1: +5 %
// inner QUIC goodput at 10 % loss, equal at 3 %): DefaultLevels with fewer repairs from 4 % to 8 % loss (16
// sources, 3 repairs: 18.75 % rather than 25 %) and fewer above 8 % (8, 2: 25 % rather than 37.5 %).
var RomeFECLevels = []fec.Level{
	{MaxLoss: 0.001},
	{MaxLoss: 0.015, Step: 32, Repairs: 2},
	{MaxLoss: 0.04, Step: 16, Repairs: 2},
	{MaxLoss: 0.08, Step: 16, Repairs: 3},
	{MaxLoss: 1, Step: 8, Repairs: 2},
}

// NewRomeFECSession is a udpfec FECSession: Solomon's, with RomeFECLevels.
func NewRomeFECSession(port FECPort, limiter FECLimiter, counters *FECCounters) *FECSession {
	s := NewFECSession(port, limiter, counters, false)
	if romeFECOwnLevels() {
		s.SetLevelTable(RomeFECLevels)
	}
	// Sparse real-time repair (fec_sparse.go; built-in switch udpfec-sparse, R21): a slow flow's every source is
	// followed by a repair, so a lost real-time packet is rebuilt one packet behind, not 10 to 20 ms late.
	s.SetSparseRepair(exp.On(romeExpFECSparse))
	return s
}

// romeFECOwnLevels reports whether udpfec uses Rome's tables; exp:udpfec-levels=default keeps Solomon's (A/B).
func romeFECOwnLevels() bool {
	v, _ := exp.Value("udpfec-levels")
	return v != "default"
}

// romeFECPort is an FECSession's port over one session stream's HTTP Datagrams. SendFEC runs under the
// FECSession's lock (then the control's), so buf needs no lock of its own.
type romeFECPort struct {
	c    *romeControl
	conn *quic.Conn
	room func() int
	buf  []byte
}

func (p *romeFECPort) SendFEC(kind Kind, payload []byte) error {
	k := byte(rome.FECKindData)
	if kind == Repair {
		k = rome.FECKindRepair
	}
	p.buf = append(append(p.buf[:0], rome.FECFlowID, k), payload...)
	p.c.mu.Lock()
	if p.c.closed {
		p.c.mu.Unlock()
		return ErrFECRefused
	}
	err := p.c.datagram(p.buf)
	p.c.mu.Unlock()
	if err == nil {
		return nil
	}
	if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); tooLarge {
		return err // FECSession.Send reports false: the payload goes plain
	}
	return ErrFECRefused
}

// Room is the session stream's HTTP Datagram room, less the envelope flow ID, plus the Solomon envelope overhead
// FECSession takes off (an HTTP Datagram has none).
func (p *romeFECPort) Room() int {
	return p.room() - rome.FECEnvelopeHeader + v3Overhead
}

func (p *romeFECPort) RTT() (time.Duration, time.Duration) {
	if p.conn == nil {
		return 0, 0
	}
	st := p.conn.ConnectionStats()
	return st.SmoothedRTT, st.MinRTT
}

func (p *romeFECPort) NoteFEC(int) {}

// romeFECOffered reports whether this relay offers udpfec.
func romeFECOffered() bool { return exp.On(romeExpUDPFEC) }

// startFEC gives a carrier Q control with datagrams its FECSession; room is the HTTP Datagram payload room.
func (c *romeControl) startFEC(conn *quic.Conn, room func() int) {
	if !romeFECOffered() || c.datagram == nil {
		return
	}
	c.fec = NewRomeFECSession(&romeFECPort{c: c, conn: conn, room: room}, romeFECSlots, &RomeFECCounters)
	c.fecRoom = room
	if conn != nil {
		c.fecGate = NewRomeFECGate(func() (uint64, uint64) {
			st := conn.ConnectionStats()
			return st.PacketsSent, st.PacketsLost
		})
		c.fecGate.Total = &RomeFECGateOns
		if RomeFECFloorRule() {
			c.fecGate.Floor = func() (losstol.FloorSample, bool) { return RomeSenderFloor(conn) }
		}
		c.fecGate.OnLoss = c.fec.SeedLoss
	}
	c.fecTx.Total = &RomeFECSplit
}

// stopFEC ends the control's FECSession (the stream ended).
func (c *romeControl) stopFEC() {
	if c.fec != nil {
		c.fec.Close()
	}
}

// takeFEC applies the client's ROME_SETTINGS: UDP_FEC=1 starts sending through FEC.
func (c *romeControl) takeFEC(set rome.Settings) {
	if c != nil && c.fec != nil && set.Get(rome.SettingUDPFEC, 0) == 1 {
		c.fecSend.Store(true)
	}
}

// sendFEC sends a flow's payload as an envelope, or split into several; false when it must go plain (FEC not taken
// up, or too large even split).
func (c *romeControl) sendFEC(id uint64, payload []byte) bool {
	if c.fec == nil || !c.fecSend.Load() || !c.fecGate.On() {
		return false
	}
	return c.fecTx.Send(c.fec, rome.AppendDatagramPayload(make([]byte, 0, 8+len(payload)), id, payload), c.fecRoom())
}

// RomeFECMessageRoom is the largest FEC message (an HTTP Datagram payload, or a piece of one) that goes in one
// protected envelope at an HTTP Datagram room of datagramRoom bytes.
func RomeFECMessageRoom(datagramRoom int) int {
	return min(datagramRoom-rome.FECEnvelopeHeader, MaxPayloadSize) - SeqDataHeader
}

// RomeFECSender sends one side's UDP payloads through its FECSession, splitting those over the room
// (rome.Fragments). Safe for concurrent use.
type RomeFECSender struct {
	id atomic.Uint32
	// Split counts payloads sent in pieces; Total, when set, too (a relay's count across its sessions).
	Split atomic.Uint64
	Total *atomic.Uint64

	// The share of payloads split, smoothed, picks the level table: a split payload is lost when any of its pieces
	// is, so it needs RomeFECLevelsSplit's denser top level (UDP lab, n=3, 10 % loss: PMTUD origin 8.7 Mbit/s with
	// RomeFECLevels against 10.7 with the denser row).
	mu    sync.Mutex
	share float64
	dense bool
}

// RomeFECLevelsSplit is RomeFECLevels with DefaultLevels' top row (8 sources, 3 repairs), for a sender whose payloads
// are mostly split.
var RomeFECLevelsSplit = []fec.Level{
	{MaxLoss: 0.001},
	{MaxLoss: 0.015, Step: 32, Repairs: 2},
	{MaxLoss: 0.04, Step: 16, Repairs: 2},
	{MaxLoss: 0.08, Step: 16, Repairs: 3},
	{MaxLoss: 1, Step: 8, Repairs: 3},
}

// The split share's smoothing and the hysteresis of the table switch.
const (
	romeFECSplitGain  = 1.0 / 64
	romeFECDenseAbove = 0.3
	romeFECLeanBelow  = 0.1
)

// note records whether a payload was split and switches s's table when the share crosses a threshold.
func (t *RomeFECSender) note(s *FECSession, split bool) {
	if !romeFECOwnLevels() {
		return
	}
	x := 0.0
	if split {
		x = 1
	}
	t.mu.Lock()
	t.share += (x - t.share) * romeFECSplitGain
	var table []fec.Level
	switch {
	case !t.dense && t.share > romeFECDenseAbove:
		t.dense, table = true, RomeFECLevelsSplit
	case t.dense && t.share < romeFECLeanBelow:
		t.dense, table = false, RomeFECLevels
	}
	t.mu.Unlock()
	if table != nil {
		s.SetLevelTable(table)
	}
}

// RomeFECSplit counts the relay's UDP payloads sent in pieces across its Rome sessions.
var RomeFECSplit atomic.Uint64

// Send sends msg (an HTTP Datagram payload) through s, whole when it fits, else in pieces; false when it must go
// plain (over MaxFragments pieces, or the session refused it).
func (t *RomeFECSender) Send(s *FECSession, msg []byte, datagramRoom int) bool {
	room := min(RomeFECMessageRoom(datagramRoom), fec.MaxProtected)
	if len(msg) <= room {
		t.note(s, false)
		return s.Send(msg)
	}
	pieces := rome.Fragments(msg, uint16(t.id.Add(1)), room)
	if pieces == nil {
		return false
	}
	t.note(s, true)
	t.Split.Add(1)
	if t.Total != nil {
		t.Total.Add(1)
	}
	for _, p := range pieces {
		if !s.Send(p) {
			return true // the room shrank under us: this payload is lost, as UDP may be
		}
	}
	return true
}

// RomeFECJoiner turns one side's received FEC messages back into HTTP Datagram payloads. Safe for concurrent use.
type RomeFECJoiner struct {
	mu sync.Mutex
	r  rome.Reassembler
}

// Message delivers the flow payload msg carries: itself, or a split payload once its last piece arrived. Malformed
// messages and reserved flow IDs are dropped.
func (j *RomeFECJoiner) Message(msg []byte, deliver func(flow uint64, payload []byte)) {
	id, rest, err := rome.ParseDatagramPayload(msg)
	if err != nil {
		return
	}
	if id == rome.FECFragFlowID {
		j.mu.Lock()
		whole, err := j.r.Add(rest)
		j.mu.Unlock()
		if err != nil || whole == nil {
			return
		}
		if id, rest, err = rome.ParseDatagramPayload(whole); err != nil {
			return
		}
	}
	if id <= rome.MaxFlowID {
		deliver(id, rest)
	}
}

// RomeFECEnvelope splits an HTTP Datagram payload on flow 0 (after the flow ID) into the envelope's kind and body.
func RomeFECEnvelope(b []byte) (Kind, []byte, bool) {
	if len(b) < 1 {
		return 0, nil, false
	}
	switch b[0] {
	case rome.FECKindData:
		return SeqData, b[1:], true
	case rome.FECKindRepair:
		return Repair, b[1:], true
	}
	return 0, nil, false
}

// fecDatagram takes a client envelope and hands the payloads it yields to their flows.
func (s *romeSession) fecDatagram(c *romeControl, b []byte) {
	if c == nil || c.fec == nil {
		return // not offered: unknown flows are dropped (§7.2)
	}
	kind, b, ok := RomeFECEnvelope(b)
	if !ok {
		return
	}
	c.fec.Receive(kind, b, func(msg []byte) { c.fecRx.Message(msg, s.udpFromClient) })
}

// RomeFECGate decides whether one side sends its UDP payloads through FEC at all: only once its own connection
// loses packets (QUIC's loss count, which needs no help from the peer). On a clean path payloads go plain, as without
// udpfec: no envelope bytes, no repairs, no reports. It turns on at romeFECGateMinLost lost packets that are also
// romeFECGateRate of those sent since the window began, and off after romeFECGateQuiet (60 s) without a loss.
// exp:udpfec-always keeps it on. Safe for concurrent use.
type RomeFECGate struct {
	stats func() (sent, lost uint64) // nil: always on
	// OnLoss, when set, gets the measured loss when the gate turns on (outside its lock).
	OnLoss func(loss float64)
	// Ons counts the times the gate turned on.
	Ons atomic.Uint64

	mu             sync.Mutex
	have, on       bool
	at, lastLoss   time.Time
	sent0, lost0   uint64 // the window's start
	prevLost       uint64
	sampleInterval time.Duration
	quiet          time.Duration
	Total          *atomic.Uint64 // also counts Ons when set (a side's sum across its gates)

	// Floor, when set and ok, is the connection's loss-tolerant sender's view of the path (R21 loss-2a) and decides
	// the gate instead of the packet counts: see sampleFloor. Not ok (another sender, such as turbo or BBRv1), or a
	// sender that is not learning its floor: the packet rule above.
	Floor func() (losstol.FloorSample, bool)
	// The floor rule's state: the sender's round count last seen, the consecutive rounds at or over
	// romeFECFloorOn, and since when the floor has been under romeFECFloorOff.
	floorRounds uint64
	floorAbove  int
	floorBelow  time.Time
	floorRule   bool // the last sample was decided by the floor rule
	// The sender's learned-round count last seen and its round count then: a sender that has not learned for
	// romeFECFloorStale rounds says nothing about the path (learning).
	floorLearned, floorLearnedAt uint64
}

// The floor rule (R21 loss-2a). The packet rule turns FEC on at any 3 losses that are 0.1 % of the window, which a
// queue overflow or a policer's drops meet as easily as random loss, and repairs sent into congestion are more
// load. A loss-tolerant sender already tells the two apart: its floor is learned only from queue-free rounds, and a
// policer hold marks loss that went away when the sender stopped paying it back.
//
//   - On: the raw floor at or over romeFECFloorOn (0.3 %) for romeFECFloorRounds (2) rounds of the sender in a
//     row, and no policer hold in force or ended within romeFECHoldClear (80 s, the longest hold). The raw floor,
//     not AmbientLoss: that is 0 under the sender's own 0.5 % threshold, and a path at 0.3 % still wants repair.
//   - Off: the raw floor under romeFECFloorOff (0.1 %) for romeFECFloorQuiet (10 s). Under a hold the floor is
//     held at the probe's loss, so a gate that was on turns off by this rule if that loss is low.
const (
	romeFECFloorOn     = 0.003
	romeFECFloorOff    = 0.001
	romeFECFloorRounds = 2
	romeFECFloorQuiet  = 10 * time.Second
	romeFECHoldClear   = 80 * time.Second
	// romeFECFloorStale: after this many rounds of the sender without one it could learn from, its floor is not
	// read and the packet rule decides. A low-rate real-time flow keeps a loss-tolerant sender app-limited in
	// STARTUP, where it never learns: its floor is 0 at any loss (rometest's udpfec emulation at 10 % loss had the
	// relay send no repair at all under the floor rule alone).
	romeFECFloorStale = 8
	// romeFECFloorStaleAge bounds the same in time: a sample older than this is not read. A sender with traffic
	// ends a round every round trip, so ten seconds without one is a sender that is gone or idle.
	romeFECFloorStaleAge = 10 * time.Second
)

// RomeFECFloorSwitch is the built-in switch of the gate's floor rule in core/rome/exp ("udpfec-floor=off" keeps the
// packet rule on both ends).
const RomeFECFloorSwitch = "udpfec-floor"

// RomeFECFloorRule reports whether a new gate reads its connection's loss-tolerant sender (the switch, read when
// the gate is made).
func RomeFECFloorRule() bool { return exp.On(RomeFECFloorSwitch) }

// learning reports whether the sender is learning its floor (g.mu held): it has learned at least once, within
// its last romeFECFloorStale rounds, and its latest sample is no older than romeFECFloorStaleAge. The rounds are
// the noted sender's own, so a sender that stopped having rounds would look as fresh as at its last one for ever:
// one that quic-go replaced by NewReno after a fault (RomeSenderFloor also sees that by the connection's
// fallback count), or one on an idle connection. Its floor is then not read and the packet rule decides.
func (g *RomeFECGate) learning(s losstol.FloorSample, now time.Time) bool {
	if s.Learned != g.floorLearned {
		g.floorLearned, g.floorLearnedAt = s.Learned, s.Rounds
	}
	if !s.At.IsZero() && now.Sub(s.At) > romeFECFloorStaleAge {
		return false
	}
	return s.Learned > 0 && s.Rounds-g.floorLearnedAt <= romeFECFloorStale
}

// sampleFloor is sample's work when the loss-tolerant sender's floor decides (g.mu held).
func (g *RomeFECGate) sampleFloor(s losstol.FloorSample, now time.Time) (on bool, seed float64) {
	if s.Rounds != g.floorRounds { // one observation per round of the sender, however often On is asked
		g.floorRounds = s.Rounds
		if s.Floor >= romeFECFloorOn {
			g.floorAbove++
		} else {
			g.floorAbove = 0
		}
	}
	held := s.HeldWithin(romeFECHoldClear, now)
	if !g.on && g.floorAbove >= romeFECFloorRounds && !held {
		g.on, g.floorBelow = true, time.Time{}
		seed = s.Floor
		g.Ons.Add(1)
		if g.Total != nil {
			g.Total.Add(1)
		}
	}
	if s.Floor < romeFECFloorOff {
		if g.floorBelow.IsZero() {
			g.floorBelow = now
		} else if g.on && now.Sub(g.floorBelow) >= g.floorQuiet() {
			g.on = false
		}
	} else {
		g.floorBelow = time.Time{}
	}
	return g.on, seed
}

// floorQuiet is romeFECFloorQuiet scaled as a test scales quiet.
func (g *RomeFECGate) floorQuiet() time.Duration {
	if g.quiet != romeFECGateQuiet {
		return g.quiet
	}
	return romeFECFloorQuiet
}

// RomeFECGateOns counts the relay's gates turning on, across its Rome sessions.
var RomeFECGateOns atomic.Uint64

const (
	romeFECGateMinLost = 3
	romeFECGateRate    = 0.001
	romeFECGateWindow  = 4096 // packets sent: the window starts again after this many
	romeFECGateQuiet   = 60 * time.Second
	romeFECGateEvery   = 20 * time.Millisecond
)

// NewRomeFECGate returns a gate over a connection's sent and lost packet counts (nil: always on).
func NewRomeFECGate(stats func() (sent, lost uint64)) *RomeFECGate {
	if exp.On("udpfec-always") {
		stats = nil
	}
	return &RomeFECGate{stats: stats, sampleInterval: romeFECGateEvery, quiet: romeFECGateQuiet}
}

// On reports whether payloads go through FEC now.
func (g *RomeFECGate) On() bool {
	if g == nil || g.stats == nil {
		return true
	}
	on, seed := g.sample()
	if seed > 0 && g.OnLoss != nil {
		g.OnLoss(seed)
	}
	return on
}

// sample is On's work under the lock; seed is the loss measured when the gate just turned on (0 otherwise).
func (g *RomeFECGate) sample() (on bool, seed float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if g.have && now.Sub(g.at) < g.sampleInterval {
		return g.on, 0
	}
	if g.Floor != nil {
		if s, ok := g.Floor(); ok && g.learning(s, now) {
			g.at, g.have, g.floorRule = now, true, true
			return g.sampleFloor(s, now)
		}
		if g.floorRule { // the sender changed (turbo, a new connection's BBRv1): the packet rule starts afresh
			g.floorRule, g.have, g.floorAbove, g.floorBelow = false, false, 0, time.Time{}
			g.lastLoss = now
		}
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
		} else if dl, ds := lost-g.lost0, sent-g.sent0; dl >= romeFECGateMinLost && float64(dl) >= romeFECGateRate*float64(ds) {
			g.on, g.lastLoss = true, now
			seed = float64(dl) / float64(max(ds, 1))
			g.Ons.Add(1)
			if g.Total != nil {
				g.Total.Add(1)
			}
		}
	}
	if sent-g.sent0 > romeFECGateWindow {
		g.sent0, g.lost0 = sent, lost
	}
	if g.on && now.Sub(g.lastLoss) > g.quiet {
		g.on = false
	}
	return g.on, seed
}
