package cuventransport

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/yujielab/cuven-vpn/core/internal/fec"
)

// DESIGN19 LOSSY-1 on one carrier session (NegFEC, HTTPS/3 only; docs/roadmap/handoff/shield-lossy1.md is the
// specification). FECSession is both halves on one side of the session:
//
//   - the sender of this side's direction: every WireGuard message goes as a SeqData envelope numbered per direction;
//     the encoder (allocated only while the level is not off) adds repairs per the level, which internal/fec's
//     Controller picks from the peer's loss reports, and a burst of two once a source has waited min RTT/8; an ARQ
//     ring of at most fecRingSize sources answers the peer's NACKs while a source is younger than 2·RTT + 50 ms;
//   - the receiver of the peer's direction: internal/fec's LossJudge judges every sequence number once (10 ms
//     reorder window), its running totals go back every 50 ms in the loss TLV (with this side's Low Data Mode flag);
//     the decoder is created on the first repair (Begin past the newest seq) and recovers sources; a seq judged lost
//     and not recovered is NACKed once.
//
// Memory per session: about 45 KB (encoder) + up to fecRingSize sources while the level is not off, about 138 KB
// (decoder) while repairs arrive; both freed after fecIdle without use. A relay bounds how many sessions hold them
// (FECLimiter). Nothing is stored or logged.

const (
	fecWindow      = 32
	fecRingSize    = 256
	fecReorder     = 10 * time.Millisecond // NACK delay and the loss judge's reorder window
	fecReportEvery = 50 * time.Millisecond
	fecMinForce    = 2 * time.Millisecond
)

// fecIdle frees the encoder and ring after this long without a source (whatever the level; the next source at a
// level above off allocates them again), and the decoder after this long without repairs. A var for tests.
var fecIdle = 60 * time.Second

// fecQuietReports: no reports after this long without arrivals. A var for tests.
var fecQuietReports = time.Second

// ErrFECRefused is FECPort.SendFEC's error when the local queue refused a sealed envelope (dropped locally).
var ErrFECRefused = errors.New("cuventransport: fec envelope refused by the local queue")

// FECPort is the carrier session as an FECSession sees it.
type FECPort interface {
	// SendFEC seals payload as kind (SeqData or Repair) and queues it. It returns ErrFECRefused when the local queue
	// refused it, and another error when it could not be sealed (nothing was sent).
	SendFEC(kind Kind, payload []byte) error
	// Room is the largest envelope the path carries now.
	Room() int
	// RTT returns the smoothed and the minimum round trip time (0 when unknown).
	RTT() (srtt, minRTT time.Duration)
	// NoteFEC books n bytes of repairs or retransmissions just queued (the data report's FEC tag).
	NoteFEC(n int)
}

// FECLossObserver is an optional FECPort method: the loss the peer measured on what this side sends, as a fraction
// smoothed over at least fecLossBatch judged sequence numbers. A loss-tolerant controller takes it as the path's
// ambient (random) loss (r17-losscc: the carrier's setAmbientLoss). Called with the session's lock held: it must
// not block or call back into the session.
type FECLossObserver interface {
	AmbientLoss(fraction float64)
}

// fecLossBatch is the judged sequence numbers one ambient-loss sample spans.
const fecLossBatch = 256

// FECLimiter bounds the sessions that hold encoder or decoder memory at once (a relay's cap); nil: no bound.
type FECLimiter interface {
	Acquire() bool
	Release()
}

// FECCounters are one side's LOSSY-1 counters (atomics; the client sums them across carriers, the relay across
// sessions).
type FECCounters struct {
	RepairsSent, RepairBytes    atomic.Uint64 // repair envelopes queued and their payload bytes
	Retransmits, RetransmitByte atomic.Uint64 // ARQ resends and their message bytes
	Recovered                   atomic.Uint64 // sources the decoder gave back
	OverBudget, Refused         atomic.Uint64 // repairs the decoder's budget refused, or refused otherwise
	NackOutOfRing               atomic.Uint64 // NACKed seqs no longer in the ring (or too old): not resent
	NacksSent                   atomic.Uint64 // NACK TLVs sent
	LocalDrops                  atomic.Uint64 // SeqData our own queue refused (its seq reused: no gap, never repaired)
	Capped                      atomic.Uint64 // times the limiter kept a session's repairs off
}

type fecRingEntry struct {
	seq  uint32
	at   time.Duration
	used bool
	left uint8 // ordered release: resends left (fec_order.go)
	n    int
	msg  [fec.MaxProtected]byte
}

// FECSession is LOSSY-1's state on one side of one carrier session. Safe for concurrent use.
type FECSession struct {
	port        FECPort
	limiter     FECLimiter
	counters    *FECCounters
	start       time.Time
	constrained atomic.Bool // this side's Low Data Mode (sent in its reports)

	mu sync.Mutex
	// sender
	gate      func() (bool, float64) // SetRepairGate; nil: none
	paused    bool                   // the gate's last reading
	next      uint32
	ctl       *fec.Controller
	enc       *fec.Encoder
	ring      []fecRingEntry // fecRingSize while allocated
	ordRing   []fecRingEntry // ordered release: fecOrderRing sources at every level (fec_order.go)
	offSince  time.Duration
	pendSince time.Duration // when the first source since the last burst was added
	// forceCredit bounds the time bound's forced repairs to twice the level's own ratio per source (at a low
	// packet rate every source would otherwise get a burst of two: 200 % overhead, which on a lossy path QUIC's own
	// congestion control turns into more loss than repair recovers).
	forceCredit float64
	held        bool // holds a limiter slot
	// the ambient-loss feed (FECLossObserver): the last report's totals, the batch so far and the smoothed figure.
	lossLast            [2]uint32
	lossHave            bool
	lossLost, lossJudge uint64
	lossEWMA            float64
	capped              bool // the limiter refused: repairs stay off
	// receiver
	judge       *fec.LossJudge
	dec         *fec.Decoder
	lastRepair  time.Duration
	lastArrival time.Duration
	nackedSeqs  map[uint32]bool // NACKed and not yet seen again: a later copy is a retransmission
	nacks       []SeqNack       // pending NACKs, each a 32-seq mask
	reportDue   bool
	lastReport  time.Duration
	timer       *time.Timer
	armed       bool // a tick is scheduled
	idleWait    bool // the scheduled tick is the quiet one, fecIdle away: a send brings it forward
	lastSource  time.Duration
	closed      bool
	scratch     []byte
	repairBuf   []byte
	// recvOut and recvPayload are ReceiveInto's scratch under mu: the messages one payload yields, in order, and
	// the payload they may alias; collect is the prebuilt callback that fills recvOut (no closure per packet).
	recvOut     [][]byte
	recvPayload []byte
	collect     func([]byte)
	// ord is ordered release (fec_order.go; R18 proposal, off unless SetOrdered).
	ord fecOrder
	// sparse is sparse real-time repair (fec_sparse.go; Cuven Rome's udpfec only, off unless SetSparseRepair).
	sparse fecSparse
	// coverMsgs: cover goes as numbered SeqData and arriving cover messages are dropped (fec_cover.go, P6).
	coverMsgs bool
}

// NewFECSession returns the session's LOSSY-1 state; constrained is this side's Low Data Mode at the start.
func NewFECSession(port FECPort, limiter FECLimiter, counters *FECCounters, constrained bool) *FECSession {
	if counters == nil {
		counters = new(FECCounters)
	}
	s := &FECSession{port: port, limiter: limiter, counters: counters, start: time.Now(),
		judge: fec.NewLossJudge(fecReorder), nackedSeqs: map[uint32]bool{}}
	s.constrained.Store(constrained)
	s.ctl = fec.NewController(false, 0)
	s.collect = s.collectLocked
	return s
}

// SetRepairGate gives the session its carrier's gate (gated_carriage.go, NEG rcg): while gate reports paused, this
// side's data rides the reliable stream, so a source is numbered and sent as before but stays outside the encoder
// (fec.Encoder.Skip, as an unprotected source: the peer's decoder does not expect it in a repair) and the resend
// ring, and no repair is made. When the gate opens, the level is raised at once to what the gate's own measure of
// the connection's loss calls for (fec.Controller.Seed): the peer's reports saw no loss on the stream, so the
// controller would otherwise start from off. Repairs made after that cover only sources sent since, plus any still
// in the window from before the pause. Call it before the first send; nil: no gate.
func (s *FECSession) SetRepairGate(gate func() (paused bool, loss float64)) {
	s.mu.Lock()
	s.gate = gate
	s.mu.Unlock()
}

// gateLocked reads the gate and handles its opening.
func (s *FECSession) gateLocked(now time.Duration) bool {
	if s.gate == nil {
		return false
	}
	paused, loss := s.gate()
	if s.paused && !paused && s.ctl.Seed(loss, now) {
		s.applyLevelLocked(now)
	}
	s.paused = paused
	return paused
}

// SeedLoss raises the repair level at once to what loss (a fraction, from outside the peer's reports) calls for
// (fec.Controller.Seed; Cuven Rome's udpfec gate). Solomon's sessions never call it.
func (s *FECSession) SeedLoss(loss float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	now := s.now()
	if s.ctl.Seed(loss, now) {
		s.applyLevelLocked(now)
	}
}

// SetLevelTable gives this session's controller its own level table (fec.Controller.SetTable; Cuven Rome's udpfec).
// Solomon's sessions keep the default. Call it before the first send.
func (s *FECSession) SetLevelTable(levels []fec.Level) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ctl.SetTable(levels) {
		return false
	}
	if s.enc != nil {
		s.applyLevelLocked(s.now()) // the new table's schedule at the same level, now
	}
	return true
}

func (s *FECSession) now() time.Duration { return time.Since(s.start) }

// SetConstrained records this side's Low Data Mode (sent in the next report).
func (s *FECSession) SetConstrained(on bool) { s.constrained.Store(on) }

// Level returns the sender's current level index (0: off).
func (s *FECSession) Level() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	lv, _ := s.ctl.Level()
	return lv
}

// Close stops the timers and frees the codec state.
func (s *FECSession) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	s.freeSenderLocked()
	s.dec = nil
	s.releaseLocked()
}

// Send sends msg (a WireGuard message) as a SeqData envelope, with any pending TLVs, then the repairs it makes due.
// It reports false, sending nothing, when msg does not fit a SeqData envelope at the current room: the caller sends it
// as plain Data (unnumbered, unprotected).
func (s *FECSession) Send(msg []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	room := s.port.Room() - v3Overhead
	if SeqDataHeader+len(msg) > min(room, MaxPayloadSize) {
		return false
	}
	if s.ord.on && len(msg) <= ReliableMin() {
		// Ordered release: a message this small (a bare TCP ACK, a DNS query) stays outside the numbered sequence,
		// so it neither waits behind a gap nor makes one (reliable_carriage.go, ReliableMinMessage).
		return false
	}
	now := s.now()
	tlvs := s.tlvsLocked(room - SeqDataHeader - len(msg))
	seq := s.next
	s.next++
	s.scratch = AppendSeqData(s.scratch[:0], seq, tlvs, msg)
	if err := s.port.SendFEC(SeqData, s.scratch); err != nil {
		// Nothing carrying the seq left: it is reused, so the peer sees no gap and repairs never cover it.
		s.next--
		s.restoreTLVsLocked(tlvs)
		if !errors.Is(err, ErrFECRefused) {
			return false // not sealed: the caller sends plain Data (and learns of the error there)
		}
		s.counters.LocalDrops.Add(1) // our own queue refused it
		return true
	}
	s.sentLocked(seq, msg, now)
	return true
}

// sentLocked feeds a queued source to the encoder and the ring and sends the repairs due.
func (s *FECSession) sentLocked(seq uint32, msg []byte, now time.Duration) {
	s.lastSource = now
	if s.ord.on {
		// Ordered release (fec_order.go): the resend ring exists at every level, and a report-only SeqData is in
		// it too, so the peer's hold behind any lost seq ends with its resend.
		if s.ordRing == nil {
			s.ordRing = make([]fecRingEntry, fecOrderRing)
		}
		e := &s.ordRing[seq%fecOrderRing]
		e.seq, e.at, e.used, e.left = seq, now, len(msg) <= len(e.msg), fecOrderResends
		e.n = copy(e.msg[:], msg)
	}
	if s.gateLocked(now) {
		// Stream-borne (SetRepairGate): numbered, unprotected, not resendable.
		if s.enc != nil {
			s.enc.Skip(seq)
		}
		return
	}
	if s.enc == nil {
		// Freed while quiet (fecIdle) at a level above off: allocate again, unless the limiter capped the session.
		lv, l := s.ctl.Level()
		if lv == 0 || s.capped || !s.allocSenderLocked() {
			return
		}
		s.enc.SetSchedule(l.Step, l.Repairs)
	}
	if len(msg) == 0 {
		s.enc.Skip(seq)
		return
	}
	if s.enc.Pending() == 0 {
		s.pendSince = now
	}
	if !s.ord.on {
		e := &s.ring[seq%fecRingSize]
		e.seq, e.at, e.used = seq, now, len(msg) <= len(e.msg)
		e.n = copy(e.msg[:], msg)
	}
	s.enc.SetMaxRepair(max(fec.MinRepair, min(s.port.Room()-v3Overhead, fec.MaxRepair)))
	if _, l := s.ctl.Level(); l.Step > 0 {
		s.forceCredit = min(s.forceCredit+2*float64(l.Repairs)/float64(l.Step), 2)
	}
	s.repairsLocked(s.enc.Add(seq, msg))
	s.sparseRepairLocked(now, len(msg))
	s.armLocked(now)
}

// repairsLocked sends the n repairs owed and returns the bytes of the repairs this call queued (this session's:
// the counters can be shared by many sessions).
func (s *FECSession) repairsLocked(n int) (sent int) {
	if s.paused {
		return 0 // SetRepairGate: what is owed waits for the gate to open and then covers the window as it is
	}
	for range n {
		s.repairBuf = s.enc.NextRepair(s.repairBuf[:0])
		if len(s.repairBuf) == 0 {
			return sent
		}
		if s.port.SendFEC(Repair, s.repairBuf) == nil {
			s.port.NoteFEC(len(s.repairBuf) + v3Overhead)
			s.counters.RepairsSent.Add(1)
			s.counters.RepairBytes.Add(uint64(len(s.repairBuf)))
			sent += len(s.repairBuf)
		}
	}
	return sent
}

// tlvsLocked takes the pending report and one NACK that fit space bytes.
func (s *FECSession) tlvsLocked(space int) SeqTLVs {
	var t SeqTLVs
	if s.reportDue && space >= seqLossSize {
		lost, judged := s.judge.Totals()
		t.Loss = &SeqLoss{Lost: lost, Judged: judged, Constrained: s.constrained.Load()}
		s.reportDue, space = false, space-seqLossSize
	}
	if len(s.nacks) > 0 && space >= seqNackSize {
		n := s.nacks[0]
		s.nacks = s.nacks[1:]
		t.Nack = &SeqNack{First: n.First, Mask: n.Mask}
		s.counters.NacksSent.Add(1)
	}
	return t
}

// restoreTLVsLocked puts back TLVs whose envelope was dropped locally.
func (s *FECSession) restoreTLVsLocked(t SeqTLVs) {
	if t.Loss != nil {
		s.reportDue = true
	}
	if t.Nack != nil {
		s.nacks = append([]SeqNack{{First: t.Nack.First, Mask: t.Nack.Mask}}, s.nacks...)
		s.counters.NacksSent.Add(^uint64(0))
	}
}

// Receive takes a SeqData or Repair payload from the peer and calls deliver with every WireGuard message it yields
// (the message itself, recovered ones), after the session's lock is released. It reports false for a payload it
// cannot parse.
func (s *FECSession) Receive(kind Kind, payload []byte, deliver func(msg []byte)) bool {
	var out [][]byte
	s.mu.Lock()
	ok := s.receiveLocked(kind, payload, func(msg []byte) { out = append(out, append([]byte(nil), msg...)) })
	s.mu.Unlock()
	for _, m := range out {
		deliver(m)
	}
	return ok
}

// FECReceiveInto (hot path, on by default) makes ReceiveInto copy the message it delivers to dst without a per-packet
// allocation; off, ReceiveInto is Receive with the copy into dst done by the caller's rule (the same messages, in the
// same order, to the same places either way).
var FECReceiveInto = true

// ReceiveInto is Receive for a caller that wants the first message that fits dst written to dst: it returns that
// message's length with true, and calls deliver, after the session's lock is released, with every other message it
// yields (copies, in order). The messages and their order are Receive's. payload may lie in dst. ok is Receive's.
func (s *FECSession) ReceiveInto(kind Kind, payload, dst []byte, deliver func(msg []byte)) (n int, got, ok bool) {
	if !FECReceiveInto {
		ok = s.Receive(kind, payload, func(msg []byte) {
			if !got && len(msg) <= len(dst) {
				n, got = copy(dst, msg), true
				return
			}
			deliver(msg)
		})
		return n, got, ok
	}
	var rest [][]byte
	s.mu.Lock()
	s.recvOut, s.recvPayload = s.recvOut[:0], payload
	ok = s.receiveLocked(kind, payload, s.collect)
	target := -1
	for i, m := range s.recvOut {
		if len(m) <= len(dst) {
			target = i
			break
		}
	}
	// A message aliasing payload (the SeqData's own, which may lie in dst) is copied out before dst is written,
	// unless it is the one written to dst.
	for i, m := range s.recvOut {
		if i != target && s.aliasesPayload(m) {
			s.recvOut[i] = append([]byte(nil), m...)
		}
	}
	if target >= 0 {
		n, got = copy(dst, s.recvOut[target]), true
	}
	if len(s.recvOut) > 1 || (len(s.recvOut) == 1 && !got) {
		rest = make([][]byte, 0, len(s.recvOut))
		for i, m := range s.recvOut {
			if i != target {
				rest = append(rest, m)
			}
		}
	}
	clear(s.recvOut)
	s.recvOut, s.recvPayload = s.recvOut[:0], nil
	s.mu.Unlock()
	for _, m := range rest {
		deliver(m)
	}
	return n, got, ok
}

// collectLocked is ReceiveInto's callback: a message within the payload is kept as is (it is copied out before the
// lock is released), any other (recovered, in the decoder's buffers) is copied now.
func (s *FECSession) collectLocked(msg []byte) {
	if !s.aliasesPayload(msg) {
		msg = append([]byte(nil), msg...)
	}
	s.recvOut = append(s.recvOut, msg)
}

// aliasesPayload reports whether msg lies within ReceiveInto's payload.
func (s *FECSession) aliasesPayload(msg []byte) bool {
	p := s.recvPayload
	if len(msg) == 0 || len(p) == 0 {
		return false
	}
	start := uintptr(unsafe.Pointer(unsafe.SliceData(p)))
	at := uintptr(unsafe.Pointer(unsafe.SliceData(msg)))
	return at >= start && at < start+uintptr(len(p))
}

func (s *FECSession) receiveLocked(kind Kind, payload []byte, deliver func([]byte)) bool {
	if s.closed {
		return true
	}
	deliver = s.withoutCover(deliver) // P6 (fec_cover.go)
	now := s.now()
	switch kind {
	case SeqData:
		seq, tlvs, msg, err := ParseSeqData(payload)
		if err != nil {
			return false
		}
		if tlvs.Loss != nil {
			s.reportLocked(*tlvs.Loss, now)
		}
		if tlvs.Nack != nil {
			s.nackLocked(*tlvs.Nack, now)
		}
		retx := s.nackedSeqs[seq]
		delete(s.nackedSeqs, seq)
		s.judge.Arrive(seq, !retx, now)
		if len(msg) > 0 && !s.isCoverMessage(msg) {
			// Only data keeps reports going: a report-only envelope (or cover, fec_cover.go) counting as an arrival
			// would make two idle sessions report to each other every 50 ms forever.
			s.lastArrival = now
		}
		if s.ord.on {
			// Ordered release (fec_order.go): this seq and the ones it lets the decoder recover leave in order.
			if s.dec != nil {
				s.dec.Source(seq, msg, func(q uint32, m []byte) { s.orderLocked(q, m, now, deliver) })
			}
			s.orderLocked(seq, msg, now, deliver)
			s.armLocked(now)
			break
		}
		if s.dec != nil {
			s.dec.Source(seq, msg, func(_ uint32, m []byte) { deliver(m) })
		}
		if len(msg) > 0 {
			deliver(msg)
		}
		s.armLocked(now)
	case Repair:
		if s.dec == nil {
			if !s.acquireLocked() {
				return true
			}
			s.dec, _ = fec.NewDecoder(fec.Config{Window: fecWindow, Step: fecWindow, Repairs: 2})
			s.dec.Begin(s.judge.Next())
		}
		s.lastRepair = now
		before := s.dec.Recovered
		ob, rf := s.dec.OverBudget, s.dec.Refused
		recovered := func(_ uint32, m []byte) { deliver(m) }
		if s.ord.on {
			recovered = func(q uint32, m []byte) { s.orderLocked(q, m, now, deliver) }
		}
		if s.dec.Repair(payload, recovered) != nil {
			return false
		}
		s.counters.Recovered.Add(s.dec.Recovered - before)
		s.counters.OverBudget.Add(s.dec.OverBudget - ob)
		s.counters.Refused.Add(s.dec.Refused - rf)
	}
	return true
}

// reportLocked feeds the peer's loss report to the controller (less our own local drops) and applies the level.
func (s *FECSession) reportLocked(r SeqLoss, now time.Duration) {
	s.ambientLocked(r)
	s.ctl.SetConstrained(r.Constrained)
	if !s.ctl.Report(r.Lost, r.Judged, now) {
		return
	}
	s.applyLevelLocked(now)
}

// applyLevelLocked puts the controller's level into the encoder's schedule.
func (s *FECSession) applyLevelLocked(now time.Duration) {
	lv, l := s.ctl.Level()
	if lv == 0 {
		s.offSince = now
		if s.enc != nil {
			s.enc.SetSchedule(0, 0)
		}
		return
	}
	if s.enc == nil && !s.allocSenderLocked() {
		return
	}
	s.enc.SetSchedule(l.Step, l.Repairs)
}

// allocSenderLocked allocates the encoder and the ring when the level leaves off (within the limiter).
func (s *FECSession) allocSenderLocked() bool {
	if !s.acquireLocked() {
		if !s.capped {
			s.capped = true
			s.counters.Capped.Add(1)
		}
		return false
	}
	s.capped = false
	s.enc, _ = fec.NewEncoder(fec.Config{Window: fecWindow, Step: fecWindow, Repairs: 2})
	s.ring = make([]fecRingEntry, fecRingSize)
	return true
}

func (s *FECSession) freeSenderLocked() { s.enc, s.ring, s.ordRing = nil, nil, nil }

func (s *FECSession) acquireLocked() bool {
	if s.held || s.limiter == nil {
		s.held = true
		return true
	}
	if !s.limiter.Acquire() {
		return false
	}
	s.held = true
	return true
}

func (s *FECSession) releaseLocked() {
	if s.held && s.enc == nil && s.dec == nil {
		s.held = false
		if s.limiter != nil {
			s.limiter.Release()
		}
	}
}

// nackLocked resends the NACKed sources still in the ring and younger than 2·RTT + 50 ms.
func (s *FECSession) nackLocked(n SeqNack, now time.Duration) {
	srtt, _ := s.port.RTT()
	limit := 2*max(srtt, 0) + 50*time.Millisecond
	for i := range uint32(32) {
		if n.Mask&(1<<i) == 0 {
			continue
		}
		seq := n.First + i
		var e *fecRingEntry
		if s.ord.on && s.ordRing != nil {
			e = &s.ordRing[seq%fecOrderRing]
		} else if s.ring != nil {
			e = &s.ring[seq%fecRingSize]
		}
		if e == nil {
			s.counters.NackOutOfRing.Add(1)
			continue
		}
		if !e.used || e.seq != seq || now-e.at > limit {
			s.counters.NackOutOfRing.Add(1)
			continue
		}
		s.scratch = AppendSeqData(s.scratch[:0], seq, SeqTLVs{}, e.msg[:e.n])
		if s.port.SendFEC(SeqData, s.scratch) == nil {
			s.port.NoteFEC(len(s.scratch) + v3Overhead)
			s.counters.Retransmits.Add(1)
			s.counters.RetransmitByte.Add(uint64(e.n))
		}
		if e.left > 1 {
			e.left-- // ordered release answers a second NACK
		} else {
			e.used = false // once
		}
	}
}

// armLocked schedules a tick in fecReorder unless one is scheduled (a busy stream must not keep postponing it).
func (s *FECSession) armLocked(time.Duration) {
	if s.closed || s.armed && !s.idleWait {
		return
	}
	s.armed, s.idleWait = true, false
	if s.timer == nil {
		s.timer = time.AfterFunc(fecReorder, s.tick)
		return
	}
	s.timer.Reset(fecReorder)
}

// tick judges matured gaps (NACKing the lost ones the decoder did not recover), sends the report every 50 ms while
// SeqData arrives, forces a burst once a source waited min RTT/8, and frees idle state.
func (s *FECSession) tick() {
	s.mu.Lock()
	s.tickLocked()
	out, sink := s.orderTakeOut()
	s.mu.Unlock()
	if sink != nil {
		for _, m := range out {
			sink(m)
		}
	}
}

func (s *FECSession) tickLocked() {
	s.armed = false
	if s.closed {
		return
	}
	now := s.now()
	s.judge.JudgeFunc(now, func(seq uint32, lost bool) {
		if lost && (s.dec != nil && !s.dec.Present(seq) || s.dec == nil && s.ord.on) {
			s.addNackLocked(seq)
		}
	})
	s.orderTickLocked(now)
	active := now-s.lastArrival < fecQuietReports
	if active && now-s.lastReport >= fecReportEvery {
		s.reportDue, s.lastReport = true, now
	}
	if s.enc != nil && s.enc.Pending() > 0 && !s.gateLocked(now) {
		_, minRTT := s.port.RTT()
		if n := min(2, int(s.forceCredit)); n > 0 && now-s.pendSince >= max(minRTT/8, fecMinForce) {
			s.forceCredit -= float64(n)
			s.repairsLocked(s.enc.ForceBurst(n))
		}
	}
	// TLVs that waited a whole tick without data to ride on go alone.
	if s.reportDue || len(s.nacks) > 0 {
		room := s.port.Room() - v3Overhead
		tlvs := s.tlvsLocked(room - SeqDataHeader)
		seq := s.next
		s.next++
		s.scratch = AppendSeqData(s.scratch[:0], seq, tlvs, nil)
		if s.port.SendFEC(SeqData, s.scratch) == nil {
			if s.ord.on && s.ordRing != nil { // resendable, so its loss holds the peer's release for one cycle only
				e := &s.ordRing[seq%fecOrderRing]
				e.seq, e.at, e.used, e.left, e.n = seq, now, true, fecOrderResends, 0
			}
			if s.enc != nil {
				s.enc.Skip(seq)
			}
		} else {
			s.next--
			s.counters.LocalDrops.Add(1)
			s.restoreTLVsLocked(tlvs)
		}
	}
	if lv, _ := s.ctl.Level(); s.enc != nil && (now-s.lastSource >= fecIdle || lv == 0 && now-s.offSince >= fecIdle) {
		s.freeSenderLocked()
	}
	if s.dec != nil && now-s.lastRepair >= fecIdle {
		s.dec = nil
	}
	s.releaseLocked()
	// Pending sources keep the 10 ms ticks only while a forced burst can still become due (credit grows only with
	// new sources, which arm a tick themselves).
	if active || s.judge.Pending() > 0 || s.ord.count > 0 || s.enc != nil && s.enc.Pending() > 0 && s.forceCredit >= 1 && !s.paused {
		s.armLocked(now)
	} else if s.held {
		// Quiet with codec memory held: one tick at fecIdle frees it (and the limiter slot) without waiting for
		// traffic; a send or arrival before then brings the tick forward.
		s.armed, s.idleWait = true, true
		s.timer.Reset(fecIdle)
	}
}

// addNackLocked adds seq to the pending NACKs (merged into a 32-seq mask where it fits) and remembers it, so its
// retransmission is not judged as a first copy.
func (s *FECSession) addNackLocked(seq uint32) {
	s.nackedSeqs[seq] = true
	if len(s.nackedSeqs) > 4*fecRingSize { // bounded: forget the oldest-looking at random (map order)
		for k := range s.nackedSeqs {
			delete(s.nackedSeqs, k)
			break
		}
	}
	for i := range s.nacks {
		if d := seq - s.nacks[i].First; d < 32 {
			s.nacks[i].Mask |= 1 << d
			return
		}
	}
	if len(s.nacks) < 64 {
		s.nacks = append(s.nacks, SeqNack{First: seq, Mask: 1})
	}
}

// FECRelayCounters are the relay's LOSSY-1 counters across its sessions (process-wide, like FlowDupCopies).
var FECRelayCounters FECCounters

// NewFECSlots returns a limiter of n concurrent holders.
func NewFECSlots(n int) FECLimiter { return &fecSlots{ch: make(chan struct{}, max(1, n))} }

type fecSlots struct{ ch chan struct{} }

func (l *fecSlots) Acquire() bool {
	select {
	case l.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *fecSlots) Release() { <-l.ch }

// ambientLocked feeds the port's FECLossObserver, if any, one smoothed loss fraction per fecLossBatch judged.
func (s *FECSession) ambientLocked(r SeqLoss) {
	if !s.lossHave {
		s.lossLast, s.lossHave = [2]uint32{r.Lost, r.Judged}, true
		return
	}
	dj := int32(r.Judged - s.lossLast[1])
	if dj <= 0 {
		return // an old or reordered report
	}
	dl := min(max(int64(int32(r.Lost-s.lossLast[0])), 0), int64(dj))
	s.lossLast = [2]uint32{r.Lost, r.Judged}
	s.lossLost += uint64(dl)
	s.lossJudge += uint64(dj)
	if s.lossJudge < fecLossBatch {
		return
	}
	frac := float64(s.lossLost) / float64(s.lossJudge)
	s.lossLost, s.lossJudge = 0, 0
	s.lossEWMA = 0.75*s.lossEWMA + 0.25*frac
	if obs, ok := s.port.(FECLossObserver); ok {
		obs.AmbientLoss(s.lossEWMA)
	}
}

// LossRate is the path loss the peer measured on what this side sends, before repair: a fraction smoothed over
// batches of at least fecLossBatch judged seqs (the figure FECLossObserver gets). 0 before the first batch.
func (s *FECSession) LossRate() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lossEWMA
}
