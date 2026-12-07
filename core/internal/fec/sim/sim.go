// Package sim is LOSSY-1's pre-integration simulation (DESIGN19 §2.1): one inner TCP flow (Reno or CUBIC) through
// a datagram tunnel over a lossy path, with the real fec codec and a bounded tunnel-layer retransmission (hybrid
// ARQ) under a deadline, so the code shape, the repair overhead and the ARQ deadline can be chosen before wire
// integrates them. It is a discrete-event model, deterministic per seed, test tooling only.
//
// The model:
//   - The inner sender has unlimited data, MSS-sized packets (InnerPacket bytes on the tunnel), cumulative ACKs
//     with SACK-style knowledge (a packet is lost once three later ones are acknowledged, RFC 6675's rule),
//     one window reduction per recovery epoch, and an RTO of max(200 ms, SRTT + 4·RTTVAR) that collapses the window.
//   - The tunnel ingress has a send queue paced at the link rate (QueueBytes deep). A source that does not fit is
//     dropped there and never given to the encoder (DESIGN19: never repair what our own sendq dropped); repairs and
//     retransmissions take queue space too (charged to the outer window).
//   - The path drops each datagram (sources, repairs, retransmissions, NACKs, inner ACKs) by the loss model, in
//     both directions, after a one-way delay of RTT/2. There is no other queue: the tunnel paces at the bottleneck.
//   - The tunnel egress decodes, delivers sources at once and recovered ones when their repair arrives, and NACKs a
//     seq still missing NackDelay after a later one arrived, once; the ingress resends it while it is younger than
//     Deadline. A seq still missing Deadline after its gap was seen is residual loss.
//
// Optimistic, so the bridge cells must confirm: the time bound and the deadline use the true RTT (a tunnel has only
// its measured min RTT); loss reports cost no bytes; the path reorders only as Reorder says (adjacent swaps); a loss
// at the very end of a run is not counted.
package sim

import (
	"container/heap"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fec"
)

// Params is one run.
type Params struct {
	RateBps    float64       // the path's rate, bits per second
	RTT        time.Duration // the path's round-trip propagation delay
	QueueBytes int           // the tunnel ingress's send queue
	Loss       LossModel     // per-datagram loss, both directions (a fresh model per direction is made by NewLoss)
	NewLoss    func() LossModel
	CC         string // "reno" or "cubic"
	Duration   time.Duration
	Seed       uint64

	// FEC is the code shape; FEC.Window == 0 runs without repair.
	FEC fec.Config
	// ARQ: NackDelay after a later seq arrived, the egress NACKs a missing one; the ingress resends while the seq is
	// younger than Deadline (0: no ARQ).
	NackDelay, Deadline time.Duration
	// FlushAfter: a burst is forced when sources have waited this long without one (0: only every Step sources).
	FlushAfter time.Duration
	// FlushRepairs is the forced burst's size (0: 1).
	FlushRepairs int
	// Adaptive sizes the repairs to the loss the egress measures and reports (Levels); FEC.Window must be set and
	// FEC.Step/Repairs are ignored. Repairs start off.
	Adaptive bool
	Levels   []Level
	// LossEnd: the path stops dropping at this time (0: never), a lossy spell then a clean one.
	LossEnd time.Duration
	// Reorder is the share of forward datagrams the path delays past the next one (adjacent swaps).
	Reorder float64
	// ReorderWindow: the egress counts a gap as path loss only when the seq is still missing this long after the
	// gap was seen (0: NackDelay, or RTT/4 without ARQ).
	ReorderWindow time.Duration
}

// Level is one step of the adaptive schedule: while the measured loss is under MaxLoss, Repairs follow every Step
// sources (Step 0: off).
type Level struct {
	MaxLoss       float64
	Step, Repairs int
}

// DefaultLevels sizes the overhead to the loss: off below 0.1 %, then 6.25, 12.5, 25 and 37.5 % (the lead's
// decision: at 0.2 % loss, repairs lift inner CUBIC at 80 ms from 5.0 to 13.0 Mbit/s for 8 % overhead).
var DefaultLevels = []Level{
	{0.001, 0, 0},
	{0.015, 32, 2},
	{0.04, 16, 2},
	{0.08, 8, 2},
	{1, 8, 3},
}

// ConstrainedLevels are DefaultLevels with the off band up to 0.3 %: Low Data Mode (NWPath.isConstrained), where
// the user asked for fewer bytes.
var ConstrainedLevels = []Level{
	{0.003, 0, 0},
	{0.015, 32, 2},
	{0.04, 16, 2},
	{0.08, 8, 2},
	{1, 8, 3},
}

// The loss controller (handoff §8; wire implements the same):
//
//   - the egress judges every tunnel seq once: received (a first copy, not a retransmission) or lost (still missing
//     ReorderWindow after the gap was seen; a late arrival inside that window is not a loss), and counts both;
//   - every lossReportEvery it reports the two running totals (lost, judged) on the reverse path;
//   - the ingress keeps the reports covering the last lossWindow judged seqs and steps up at once, to the highest
//     level whose lower neighbour's ceiling the loss over them is confidently past (the Wilson 99 % lower bound);
//   - it steps down only after levelDwell at the current level, to the lowest level whose ceiling the loss over the
//     most recent min(seqs since the level was entered, downWindow) judged seqs is confidently under 70 % of (the
//     Wilson 99 % upper bound: evidence both ways, so a few seqs judged near a band's edge never flap the level; a
//     sliding window, so a long lossy spell does not hold the level long after it ended).
const (
	lossReportEvery = 50 * time.Millisecond
	lossWindow      = 2048
	downWindow      = 16384 // the step-down's window, in judged seqs
	levelDwell      = 3 * time.Second
	wilsonZ         = 2.576
)

// LossModel drops datagrams.
type LossModel interface{ Drop(r *rand.Rand) bool }

// Uniform is independent random loss.
type Uniform float64

func (p Uniform) Drop(r *rand.Rand) bool { return r.Float64() < float64(p) }

// GilbertElliott is the two-state burst model (per-datagram transitions).
type GilbertElliott struct {
	PGB, PBG, LossGood, LossBad float64
	bad                         bool
}

func (g *GilbertElliott) Drop(r *rand.Rand) bool {
	if g.bad {
		if r.Float64() < g.PBG {
			g.bad = false
		}
	} else if r.Float64() < g.PGB {
		g.bad = true
	}
	if g.bad {
		return r.Float64() < g.LossBad
	}
	return r.Float64() < g.LossGood
}

// GE returns a Gilbert-Elliott model with the given mean loss: bursts of four datagrams on average with 50 % loss
// inside them, 0.1 % outside.
func GE(mean float64) func() LossModel {
	return func() LossModel {
		g := &GilbertElliott{PBG: 0.25, LossGood: 0.001, LossBad: 0.5}
		pb := (mean - g.LossGood) / (g.LossBad - g.LossGood)
		g.PGB = pb * g.PBG / (1 - pb)
		return g
	}
}

// endedLoss is a loss model that stops at Params.LossEnd.
type endedLoss struct {
	LossModel
	s *sim
}

func (e endedLoss) Drop(r *rand.Rand) bool { return e.s.now < e.s.p.LossEnd && e.LossModel.Drop(r) }

// Result is one run's reading.
type Result struct {
	GoodputBps    float64 // inner bytes delivered in order to the inner receiver, per second
	InnerSent     int     // inner packets the tunnel carried (first sends and inner retransmissions)
	PathLost      int     // inner packets the path dropped
	Residual      int     // inner packets the tunnel never delivered (after repair and ARQ)
	QueueDropped  int     // inner packets the ingress queue dropped (never repaired: congestion signal)
	RepairBytes   int     // repair bytes sent
	ARQBytes      int     // retransmitted bytes sent
	SourceBytes   int     // inner bytes sent (first tunnel sends)
	InnerRTOs     int
	InnerRecovers int
	// LevelTime is the time spent at each adaptive level; Switches the level changes.
	LevelTime []time.Duration
	Switches  int
	// Repairs is the repair packets sent; Recovered the sources the egress's decoder gave back.
	Repairs, Recovered int
	// Delayed is the datagrams the reorder model held back; Late the sources that then arrived after a later seq.
	Delayed, Late int
}

// ResidualRate is the share of inner packets the tunnel lost for good.
func (r Result) ResidualRate() float64 { return float64(r.Residual) / float64(max(1, r.InnerSent)) }

// Overhead is the bytes the tunnel added per inner byte (repairs and retransmissions).
func (r Result) Overhead() float64 {
	return float64(r.RepairBytes+r.ARQBytes) / float64(max(1, r.SourceBytes))
}

// InnerPacket is the inner TCP packet's size on the tunnel (an MSS of 1350 plus headers), under fec.MaxProtected.
const InnerPacket = 1390

type eventKind int

const (
	evIngress    eventKind = iota // the ingress queue finished sending one datagram
	evArrive                      // a datagram reaches the egress
	evAck                         // an inner ACK reaches the inner sender
	evNack                        // a NACK reaches the ingress
	evRTO                         // the inner sender's RTO timer
	evNackScan                    // the egress checks its gaps
	evReport                      // the egress's loss report reaches the ingress
	evReportTick                  // the egress sends its loss report
	evStop
)

type event struct {
	at           time.Duration
	kind         eventKind
	d            datagram
	gen          int // timer generation (RTO)
	ack          innerAck
	seq          uint32 // NACK
	lost, judged int    // a loss report
}

type events []event

func (e events) Len() int           { return len(e) }
func (e events) Less(i, j int) bool { return e[i].at < e[j].at }
func (e events) Swap(i, j int)      { e[i], e[j] = e[j], e[i] }
func (e *events) Push(x any)        { *e = append(*e, x.(event)) }
func (e *events) Pop() any          { old := *e; x := old[len(old)-1]; *e = old[:len(old)-1]; return x }

// datagram is what the tunnel carries.
type datagram struct {
	repair []byte // a repair, or nil for a source
	seq    uint32 // tunnel seq of a source
	inner  int    // inner packet number of a source
	bytes  int
	retx   bool
}

type innerAck struct {
	cum   int    // every inner packet below cum has arrived
	sacks [4]int // the packet that triggered this ACK and the three received before it (SACK blocks repeat), -1 none
	sent  time.Duration
}

type sim struct {
	p      Params
	r      *rand.Rand
	now    time.Duration
	q      events
	fwd    LossModel
	rev    LossModel
	res    Result
	enc    *fec.Encoder
	dec    *fec.Decoder
	repair []byte

	// ingress queue
	queue        []datagram
	queueBytes   int
	busy         bool
	tunnelSeq    uint32
	pendingSince time.Duration         // when the first source since the last burst was added
	retxBuf      map[uint32]sentSource // by tunnel seq, for ARQ

	// egress
	gotTunnel   map[uint32]bool          // tunnel seqs delivered (arrived or recovered)
	gapSince    map[uint32]time.Duration // missing tunnel seq → when the gap was seen
	nacked      map[uint32]time.Duration
	highest     uint32
	haveHigh    bool
	seqInner    map[uint32]int  // tunnel seq → inner packet (the egress learns it from the decoded packet)
	srcArrived  map[uint32]bool // seqs whose first copy arrived after the highest (reordered), until judged
	pending     []pendingGap    // gaps waiting out the reorder window, oldest first
	lostTotal   int             // the egress's running totals
	judgedTotal int
	reports     []lossReport // the ingress's reports covering the last downWindow judged seqs, oldest first
	levelMark   lossReport   // the totals when the level was entered
	level       int          // the ingress's current adaptive level
	levelSince  time.Duration

	// inner receiver
	rcvd     map[int]bool
	cumRcv   int
	lastRcvd [4]int

	// inner sender
	cc        ccState
	nextInner int
	sentAt    map[int]time.Duration
	sacked    map[int]bool
	retxd     map[int]bool
	everRetx  map[int]bool // sent more than once (no RTT samples), kept across an RTO
	highSack  int
	cum       int
	inRecov   bool
	recoverTo int
	srtt      float64
	rttvar    float64
	rtoGen    int
	minRTT    time.Duration
	rackXmit  time.Duration // the latest send time of a delivered packet
	delivered int           // in-order inner bytes at the receiver
}

type lossReport struct{ lost, judged int }

type pendingGap struct {
	seq   uint32
	since time.Duration
}

type sentSource struct {
	inner int
	at    time.Duration
}

// Run runs one simulation.
func Run(p Params) Result {
	s := &sim{p: p, r: rand.New(rand.NewPCG(p.Seed, 99)),
		retxBuf: map[uint32]sentSource{}, gotTunnel: map[uint32]bool{}, gapSince: map[uint32]time.Duration{},
		nacked: map[uint32]time.Duration{}, srcArrived: map[uint32]bool{}, seqInner: map[uint32]int{}, rcvd: map[int]bool{},
		sentAt: map[int]time.Duration{}, sacked: map[int]bool{}, retxd: map[int]bool{}, everRetx: map[int]bool{}, highSack: -1,
		lastRcvd: [4]int{-1, -1, -1, -1}}
	if p.NewLoss != nil {
		s.fwd, s.rev = p.NewLoss(), p.NewLoss()
	} else {
		s.fwd, s.rev = p.Loss, p.Loss
	}
	if p.LossEnd > 0 {
		s.fwd, s.rev = endedLoss{s.fwd, s}, endedLoss{s.rev, s}
	}
	if p.FEC.Window > 0 {
		cfg := p.FEC
		if p.Adaptive {
			cfg.Step, cfg.Repairs = cfg.Window, 2
		}
		s.enc, _ = fec.NewEncoder(cfg)
		s.dec, _ = fec.NewDecoder(cfg)
		s.repair = make([]byte, 0, fec.MaxRepair)
		if p.Adaptive {
			s.setLevel(0)
			heap.Push(&s.q, event{at: lossReportEvery, kind: evReportTick})
		}
	}
	if s.p.ReorderWindow == 0 {
		s.p.ReorderWindow = p.NackDelay
		if s.p.ReorderWindow == 0 {
			s.p.ReorderWindow = p.RTT / 4
		}
	}
	s.cc = newCC(p.CC)
	heap.Push(&s.q, event{at: p.Duration, kind: evStop})
	s.pump()
	s.armRTO()
	heap.Push(&s.q, event{at: time.Millisecond, kind: evNackScan}) // the ARQ's gap scan and RACK's reorder timer
	for s.q.Len() > 0 {
		e := heap.Pop(&s.q).(event)
		s.now = e.at
		switch e.kind {
		case evStop:
			s.res.GoodputBps = float64(s.delivered) * 8 / p.Duration.Seconds()
			if s.res.LevelTime != nil {
				s.res.LevelTime[s.level] += s.now - s.levelSince
			}
			if s.dec != nil {
				s.res.Recovered = int(s.dec.Recovered)
			}
			for seq, since := range s.gapSince {
				// Gaps younger than the deadline may still be repaired: not counted.
				if !s.gotTunnel[seq] && s.now-since > s.p.Deadline {
					s.res.Residual++
				}
			}
			return s.res
		case evIngress:
			s.busy = false
			s.send(e.d)
			s.serve()
		case evArrive:
			s.arrive(e.d)
		case evAck:
			s.onAck(e.ack)
		case evNack:
			s.onNack(e.seq)
		case evRTO:
			if e.gen == s.rtoGen {
				s.onRTO()
			}
		case evReportTick:
			if !s.rev.Drop(s.r) {
				s.schedule(s.p.RTT/2, event{kind: evReport, lost: s.lostTotal, judged: s.judgedTotal})
			}
			s.schedule(lossReportEvery, event{kind: evReportTick})
		case evReport:
			s.adapt(e.lost, e.judged)
		case evNackScan:
			s.judgeGaps()
			if s.p.Deadline > 0 {
				s.scanGaps()
			}
			if s.enc != nil && s.p.FlushAfter > 0 && s.enc.Pending() > 0 && s.now-s.pendingSince >= s.p.FlushAfter {
				s.repairs(s.enc.ForceBurst(s.p.FlushRepairs))
			}
			if s.rackDetect() && !s.inRecov {
				s.inRecov, s.recoverTo = true, s.nextInner
				s.res.InnerRecovers++
				s.reduce()
			}
			s.pump()
			heap.Push(&s.q, event{at: s.now + time.Millisecond, kind: evNackScan})
		}
	}
	return s.res
}

func (s *sim) schedule(after time.Duration, e event) {
	e.at = s.now + after
	heap.Push(&s.q, e)
}

// --- the ingress ---

// enqueue puts a datagram on the send queue; false when it does not fit.
func (s *sim) enqueue(d datagram) bool {
	if s.queueBytes+d.bytes > s.p.QueueBytes {
		return false
	}
	s.queue = append(s.queue, d)
	s.queueBytes += d.bytes
	s.serve()
	return true
}

func (s *sim) serve() {
	if s.busy || len(s.queue) == 0 {
		return
	}
	d := s.queue[0]
	s.queue = s.queue[1:]
	s.queueBytes -= d.bytes
	s.busy = true
	tx := time.Duration(float64(d.bytes*8) / s.p.RateBps * float64(time.Second))
	s.schedule(tx, event{kind: evIngress, d: d})
}

// send puts a datagram on the path once the queue has clocked it out.
func (s *sim) send(d datagram) {
	if s.fwd.Drop(s.r) {
		if d.repair == nil && !d.retx {
			s.res.PathLost++
		}
		return
	}
	delay := s.p.RTT / 2
	if s.p.Reorder > 0 && s.r.Float64() < s.p.Reorder {
		delay += time.Duration(1.5 * InnerPacket * 8 / s.p.RateBps * float64(time.Second)) // past the next one
		s.res.Delayed++
	}
	s.schedule(delay, event{kind: evArrive, d: d})
}

// innerSend hands one inner packet to the tunnel.
func (s *sim) innerSend(inner int) bool {
	d := datagram{seq: s.tunnelSeq, inner: inner, bytes: InnerPacket}
	if !s.enqueue(d) {
		s.res.QueueDropped++
		return false
	}
	s.tunnelSeq++
	s.res.InnerSent++
	s.res.SourceBytes += InnerPacket
	s.retxBuf[d.seq] = sentSource{inner, s.now}
	if s.enc != nil {
		if s.enc.Pending() == 0 {
			s.pendingSince = s.now
		}
		s.repairs(s.enc.Add(d.seq, make([]byte, InnerPacket-4)))
	}
	return true
}

// repairs sends the n repairs owed.
func (s *sim) repairs(n int) {
	for range n {
		s.repair = s.enc.NextRepair(s.repair[:0])
		rp := append([]byte(nil), s.repair...)
		if s.enqueue(datagram{repair: rp, bytes: len(rp)}) {
			s.res.RepairBytes += len(rp)
			s.res.Repairs++
		}
	}
}

func (s *sim) onNack(seq uint32) {
	src, ok := s.retxBuf[seq]
	if !ok || s.now-src.at > s.p.Deadline {
		return
	}
	if s.enqueue(datagram{seq: seq, inner: src.inner, bytes: InnerPacket, retx: true}) {
		s.res.ARQBytes += InnerPacket
	}
}

// --- the egress ---

func (s *sim) arrive(d datagram) {
	if d.repair != nil {
		if s.dec != nil {
			_ = s.dec.Repair(d.repair, func(seq uint32, _ []byte) { s.deliverTunnel(seq) })
		}
		return
	}
	s.seqInner[d.seq] = d.inner
	if s.dec != nil {
		s.dec.Source(d.seq, make([]byte, InnerPacket-4), func(seq uint32, _ []byte) { s.deliverTunnel(seq) })
	}
	if !s.haveHigh || int32(d.seq-s.highest) > 0 {
		if s.haveHigh {
			for g := s.highest + 1; g != d.seq; g++ {
				s.pending = append(s.pending, pendingGap{g, s.now}) // judged once the reorder window passed
				if !s.gotTunnel[g] {
					if _, seen := s.gapSince[g]; !seen {
						s.gapSince[g] = s.now
					}
				}
			}
		}
		if !d.retx {
			s.judge(false)
		}
		s.highest, s.haveHigh = d.seq, true
	} else if !d.retx {
		s.res.Late++
		if len(s.pending) > 0 && int32(d.seq-s.pending[0].seq) >= 0 {
			s.srcArrived[d.seq] = true // inside the reorder window: its gap's judgement sees it (and drops it)
		}
	}
	s.deliverTunnel(d.seq)
}

// judge counts one judgement.
func (s *sim) judge(lost bool) {
	s.judgedTotal++
	if lost {
		s.lostTotal++
	}
}

// judgeGaps judges the gaps whose reorder window has passed: lost unless the first copy arrived meanwhile.
func (s *sim) judgeGaps() {
	n := 0
	for _, g := range s.pending {
		if s.now-g.since < s.p.ReorderWindow {
			break
		}
		s.judge(!s.srcArrived[g.seq])
		delete(s.srcArrived, g.seq)
		n++
	}
	s.pending = s.pending[n:]
}

func (s *sim) deliverTunnel(seq uint32) {
	if s.gotTunnel[seq] {
		return
	}
	s.gotTunnel[seq] = true
	delete(s.gapSince, seq)
	inner, ok := s.seqInner[seq]
	if !ok {
		inner, ok = s.innerOf(seq)
	}
	if ok {
		s.innerReceive(inner)
	}
}

// innerOf: a recovered source's inner packet number (in the real tunnel it is inside the recovered packet).
func (s *sim) innerOf(seq uint32) (int, bool) {
	src, ok := s.retxBuf[seq]
	return src.inner, ok
}

// scanGaps NACKs gaps older than NackDelay and writes off those older than Deadline.
func (s *sim) scanGaps() {
	// In seq order: the order decides which random draw each NACK gets, so a map's order would make runs
	// irreproducible.
	seqs := make([]uint32, 0, len(s.gapSince))
	for seq := range s.gapSince {
		seqs = append(seqs, seq)
	}
	slices.Sort(seqs)
	for _, seq := range seqs {
		since := s.gapSince[seq]
		age := s.now - since
		if age > s.p.Deadline {
			continue // residual unless it still arrives; counted at the end
		}
		if age < s.p.NackDelay {
			continue
		}
		if _, ok := s.nacked[seq]; ok {
			continue // one NACK per gap: a second retransmission would arrive after the inner sender resent it
		}
		s.nacked[seq] = s.now
		if !s.rev.Drop(s.r) {
			s.schedule(s.p.RTT/2, event{kind: evNack, seq: seq})
		}
	}
}

// --- the inner receiver ---

func (s *sim) innerReceive(inner int) {
	if !s.rcvd[inner] {
		s.rcvd[inner] = true
		for s.rcvd[s.cumRcv] {
			delete(s.rcvd, s.cumRcv)
			s.cumRcv++
			s.delivered += InnerPacket - 40
		}
	}
	s.lastRcvd = [4]int{inner, s.lastRcvd[0], s.lastRcvd[1], s.lastRcvd[2]}
	ack := innerAck{cum: s.cumRcv, sacks: s.lastRcvd, sent: s.now}
	if !s.rev.Drop(s.r) {
		s.schedule(s.p.RTT/2, event{kind: evAck, ack: ack})
	}
}

// --- the inner sender ---

type ccState struct {
	cubic    bool
	cwnd     float64
	ssthresh float64
	wmax     float64
	epoch    time.Duration
	k        float64
}

func newCC(name string) ccState {
	return ccState{cubic: name == "cubic", cwnd: 10, ssthresh: math.Inf(1)}
}

func (s *sim) inflight() int { return s.nextInner - s.cum - s.sackedAbove() }

func (s *sim) sackedAbove() int {
	n := 0
	for i := range s.sacked {
		if i >= s.cum {
			n++
		}
	}
	return n
}

// pump sends new inner packets while the window allows.
func (s *sim) pump() {
	for float64(s.nextInner-s.cum-len(s.sacked)) < s.cc.cwnd {
		if !s.innerSend(s.nextInner) {
			// The queue is full: the inner sender's packet is lost at the tunnel (the congestion signal).
			s.sentAt[s.nextInner] = s.now
			s.nextInner++
			continue
		}
		s.sentAt[s.nextInner] = s.now
		s.nextInner++
	}
}

func (s *sim) armRTO() {
	s.rtoGen++
	rto := 3 * time.Second
	if s.srtt > 0 {
		rto = time.Duration((s.srtt + 4*s.rttvar) * float64(time.Second))
	}
	rto = max(rto, 200*time.Millisecond)
	s.schedule(rto, event{kind: evRTO, gen: s.rtoGen})
}

func (s *sim) onAck(a innerAck) {
	sack := a.sacks[0]
	if t, ok := s.sentAt[sack]; ok && !s.everRetx[sack] { // Karn: no sample from a retransmitted packet
		sample := (s.now - t).Seconds()
		if s.minRTT == 0 || s.now-t < s.minRTT {
			s.minRTT = s.now - t
		}
		if s.srtt == 0 {
			s.srtt, s.rttvar = sample, sample/2
		} else {
			s.rttvar = 0.75*s.rttvar + 0.25*math.Abs(s.srtt-sample)
			s.srtt = 0.875*s.srtt + 0.125*sample
		}
	}
	for _, x := range a.sacks {
		if x >= s.cum && x < s.nextInner {
			s.sacked[x] = true
			s.highSack = max(s.highSack, x)
			if t, ok := s.sentAt[x]; ok && t > s.rackXmit {
				s.rackXmit = t
			}
		}
	}
	newly := 0
	if a.cum > s.cum {
		newly = a.cum - s.cum
		for i := s.cum; i < a.cum; i++ {
			delete(s.sacked, i)
			delete(s.sentAt, i)
			delete(s.retxd, i)
			delete(s.everRetx, i)
		}
		s.cum = a.cum
		s.armRTO()
	}
	if s.inRecov && s.cum >= s.recoverTo {
		s.inRecov = false
	}
	lostAny := s.rackDetect()
	if lostAny && !s.inRecov {
		s.inRecov, s.recoverTo = true, s.nextInner
		s.res.InnerRecovers++
		s.reduce()
	} else if newly > 0 && !s.inRecov {
		s.grow(newly)
	}
	s.pump()
}

// rackDetect is RACK (RFC 8985) as Linux runs it: a packet is lost when one sent after it has been delivered and
// it is older than SRTT plus the reordering window (min RTT / 4), so a packet the tunnel recovered a little late is
// not mistaken for a loss. It retransmits the lost ones and reports whether there were any.
func (s *sim) rackDetect() bool {
	reo := s.minRTT / 4
	srtt := time.Duration(s.srtt * float64(time.Second))
	lost := false
	for i := s.cum; i < s.nextInner; i++ {
		t, ok := s.sentAt[i]
		if !ok || s.sacked[i] || t >= s.rackXmit || s.now-t <= srtt+reo {
			continue
		}
		lost = true
		if s.innerSend(i) {
			s.retxd[i] = true
			s.everRetx[i] = true
			s.sentAt[i] = s.now
		}
	}
	return lost
}

func (s *sim) reduce() {
	c := &s.cc
	beta := 0.5
	if c.cubic {
		beta = 0.7
		c.wmax = c.cwnd
		c.epoch = s.now
		c.k = math.Cbrt(c.wmax * (1 - beta) / 0.4)
	}
	c.cwnd = max(2, c.cwnd*beta)
	c.ssthresh = c.cwnd
}

func (s *sim) grow(acked int) {
	c := &s.cc
	if c.cwnd < c.ssthresh {
		c.cwnd += float64(acked)
		return
	}
	if !c.cubic {
		c.cwnd += float64(acked) / c.cwnd
		return
	}
	t := (s.now - c.epoch).Seconds()
	target := 0.4*math.Pow(t-c.k, 3) + c.wmax
	rtt := max(s.srtt, s.p.RTT.Seconds())
	// TCP-friendly region (RFC 9438).
	reno := c.wmax*0.7 + 3*(1-0.7)/(1+0.7)*t/rtt
	target = max(target, reno)
	if target > c.cwnd {
		c.cwnd += (target - c.cwnd) / c.cwnd * float64(acked)
	} else {
		c.cwnd += 0.01 * float64(acked) / c.cwnd
	}
}

func (s *sim) onRTO() {
	s.res.InnerRTOs++
	c := &s.cc
	c.ssthresh = max(2, c.cwnd/2)
	if c.cubic {
		c.wmax, c.epoch = c.cwnd, s.now
		c.k = math.Cbrt(c.wmax * 0.3 / 0.4)
	}
	c.cwnd = 1
	s.inRecov = false
	clear(s.retxd)
	clear(s.sacked)
	s.highSack = s.cum - 1
	s.rackXmit = 0
	for i := s.cum; i < s.nextInner; i++ {
		s.everRetx[i] = true
	}
	s.nextInner = s.cum // go back N
	s.srtt *= 2
	s.armRTO()
	s.pump()
}

// adapt takes a loss report (the egress's running totals; reports can be lost or reordered, so an older one is
// ignored) and picks the level.
func (s *sim) adapt(lost, judged int) {
	now := lossReport{lost, judged}
	if n := len(s.reports); n > 0 && judged <= s.reports[n-1].judged {
		return
	}
	s.reports = append(s.reports, now)
	for len(s.reports) > 1 && judged-s.reports[1].judged >= downWindow {
		s.reports = s.reports[1:]
	}
	// back returns the newest report at least n judged seqs before this one (the zero report while there is none).
	back := func(n int) lossReport {
		for i := len(s.reports) - 1; i >= 0; i-- {
			if judged-s.reports[i].judged >= n {
				return s.reports[i]
			}
		}
		return lossReport{}
	}
	from := back(lossWindow)
	if judged-from.judged == 0 {
		return
	}
	levels := s.p.Levels
	lo := wilsonLower(lost-from.lost, judged-from.judged)
	want := s.level
	for j := len(levels) - 1; j > s.level; j-- {
		if lo >= levels[j-1].MaxLoss {
			want = j
			break
		}
	}
	if want == s.level && s.now-s.levelSince >= levelDwell && judged > s.levelMark.judged {
		base := back(downWindow) // the most recent downWindow seqs, or since the level was entered if fewer
		if base.judged < s.levelMark.judged {
			base = s.levelMark
		}
		hi := wilsonUpper(lost-base.lost, judged-base.judged)
		for j := range s.level {
			if hi < 0.7*levels[j].MaxLoss {
				want = j
				break
			}
		}
	}
	if want != s.level {
		s.res.Switches++
		s.setLevel(want)
		s.levelMark = now
	}
}

// wilsonUpper is the Wilson score interval's upper bound (99 %) for k of n.
func wilsonUpper(k, n int) float64 {
	p, z, fn := float64(k)/float64(n), wilsonZ, float64(n)
	c := p + z*z/(2*fn)
	d := z * math.Sqrt(p*(1-p)/fn+z*z/(4*fn*fn))
	return min(1, (c+d)/(1+z*z/fn))
}

// wilsonLower is the Wilson score interval's lower bound (99 %) for k of n.
func wilsonLower(k, n int) float64 {
	p, z, fn := float64(k)/float64(n), wilsonZ, float64(n)
	c := p + z*z/(2*fn)
	d := z * math.Sqrt(p*(1-p)/fn+z*z/(4*fn*fn))
	return max(0, (c-d)/(1+z*z/fn))
}

func (s *sim) setLevel(i int) {
	if s.res.LevelTime == nil {
		s.res.LevelTime = make([]time.Duration, len(s.p.Levels))
	} else {
		s.res.LevelTime[s.level] += s.now - s.levelSince
	}
	l := s.p.Levels[i]
	if !s.enc.SetSchedule(l.Step, l.Repairs) {
		panic(fmt.Sprintf("sim: level %d (%+v) is not a schedule the window carries", i, l))
	}
	s.level, s.levelSince = i, s.now
}
