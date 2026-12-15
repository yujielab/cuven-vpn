package wg

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// 断网快速恢复 (Solomon reconnect track; quic-go patch 37, Config.ProbeCeiling): the HTTPS/3 carrier's interval
// between application-data PTO probes stops growing at the ceiling for quicProbeWindow from the first PTO of a run,
// and the first 1-RTT packet heard from the relay while PTOs run sends one probe at once. Without it quic-go doubles
// the interval up to 60 s: after a 10 s outage the client's next probe is seconds away, and a window full of packets
// lost in the outage sends nothing until then. The relay's side is cuven-wg-relay -quic-probe-ceiling. Off (zero)
// by default; the lab row sets CUVEN_QUIC_PROBE_CEILING=ms, the app 实验性功能's outage-recover.
//
// The cost and the tell: during an outage with a probe outstanding, one probe packet per ceiling for at most
// quicProbeWindow (at 200 ms about 75 packets) instead of quic-go's doubling series (about 6 in 15 s).
var quicProbeCeiling atomic.Int64

// quicProbeWindow is how long a run of PTOs probes at the ceiling: longer than the matrix's 10 s outage.
const quicProbeWindow = 15 * time.Second

// quicProbeJitter is the ceiling's jitter (quic-go patch 45) as a fraction of it: at 200 ms each interval is drawn
// from 150–250 ms, so a dead path sees no fixed period.
const quicProbeJitterDivisor = 4

// probeDemandIdle is how long after the last inner packet sent the ceiling stays armed (Rome's recover-probe: only
// while the session has demand). An idle tunnel's outage keeps quic-go's doubling backoff.
const probeDemandIdle = 5 * time.Second

// QUICProbeCeilingDefault is the ceiling the app's switch sets (Rome's recover-probe uses the same value).
const QUICProbeCeilingDefault = 200 * time.Millisecond

// SetQUICProbeCeiling sets the probe ceiling of HTTPS/3 carriers dialled from now on; zero or less is quic-go's
// backoff.
func SetQUICProbeCeiling(d time.Duration) { quicProbeCeiling.Store(int64(max(d, 0))) }

// quicProbeSplit is P7's bounded probing (quic-go patch 46, docs/research/solomon-security-review.md M3): one probe
// per PTO, doubling every second one, so an outage never sees more probe packets than quic-go's doubling pairs, while
// the gaps between them are probed; the first packet heard while PTOs run is answered at once. The ceiling, if set,
// wins.
var quicProbeSplit atomic.Bool

// SetQUICProbeSplit turns split probe pairs on for HTTPS/3 carriers dialled from now on.
func SetQUICProbeSplit(on bool) { quicProbeSplit.Store(on) }

// probeOnHeard is the reactive probe (R20, quic-go patch 58; built in, CUVEN_LAB_OFF name "probe-heard"). It is the
// part of outage recovery that leaves the PTO timer alone: its expiries and their probes stay quic-go's. Two events
// send one extra probe at once, at most one per PTO interval and only while PTOs run with data outstanding:
//   - the first 1-RTT packet heard from the relay (the relay's own probe, or its answer to ours);
//   - an OS path event that says a network is available (carrierManager.networkChanged → probePathEvent): the
//     client usually learns that the path is back before either end's backed-off timer fires.
//
// The relay's half is cuven-wg-relay -quic-probe-heard, armed per authorized session. Why it matters: after an
// outage a window full of swallowed packets sends nothing until a probe is acknowledged. Lab (R18, n=3, 5 s outage,
// running download): the first new byte came 4.6 s after the path's return; with the probe-on-heard half alone
// 0.8–4.2 s, whichever end's timer fired first. The path event is what removes that wait on a device; it has not
// been measured.
//
// What an observer can see (README 仍可被观察的信息, SOLOMON.md):
//   - With neither event, nothing: the same probes at the same times as quic-go.
//   - A path event while the path is in fact still dead puts one packet on the wire that quic-go would not send
//     (the timer-driven probes after it keep their times).
//   - An active observer who drops only one direction sees the blocked end answer the other's packets with one
//     probe per PTO interval at once: relay → client dropped while the client keeps sending makes the relay probe,
//     and the reverse makes the client probe. Stock quic-go would stay silent until its timer.
var probeOnHeard atomic.Bool

// applyProbeCeiling sets the outage-recovery switches on a carrier's QUIC configuration.
func applyProbeCeiling(c *quic.Config) {
	c.ProbeOnHeard = probeOnHeard.Load() // quic-go patch 58
	c.ProbeSplit = quicProbeSplit.Load() // quic-go patch 46
	if d := time.Duration(quicProbeCeiling.Load()); d > 0 {
		c.ProbeCeiling, c.ProbeCeilingWindow = d, quicProbeWindow
		c.ProbeCeilingJitter = d / quicProbeJitterDivisor
	}
}

// probeDemand arms a connection's probe ceiling while the tunnel carries inner data: from an inner packet sent until
// probeDemandIdle after the last one. Patch 37 reads it on every PTO.
type probeDemand struct {
	conn *quic.Conn
	ctx  context.Context
	last atomic.Int64 // Unix nanoseconds of the latest touch
	on   atomic.Bool
	mu   sync.Mutex
}

// newProbeDemand returns the demand of a new carrier connection, disarmed; nil while the ceiling is off.
func newProbeDemand(conn *quic.Conn, ctx context.Context) *probeDemand {
	if conn == nil || quicProbeCeiling.Load() <= 0 {
		return nil
	}
	conn.SetProbeDemand(false)
	return &probeDemand{conn: conn, ctx: ctx}
}

// touch notes inner data sent now.
func (d *probeDemand) touch(now time.Time) {
	if d == nil {
		return
	}
	d.last.Store(now.UnixNano())
	if d.on.Load() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.on.Load() && d.ctx.Err() == nil {
		d.on.Store(true)
		d.conn.SetProbeDemand(true)
		time.AfterFunc(probeDemandIdle, d.check)
	}
}

// check disarms the ceiling once probeDemandIdle passed without a touch, or looks again later.
func (d *probeDemand) check() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil {
		d.on.Store(false)
		return
	}
	if idle := time.Since(time.Unix(0, d.last.Load())); idle < probeDemandIdle {
		time.AfterFunc(probeDemandIdle-idle, d.check)
		return
	}
	d.on.Store(false)
	d.conn.SetProbeDemand(false)
}

// touchProbeDemand passes an inner send to the current HTTPS/3 carrier's demand, at most once a second.
func (m *carrierManager) touchProbeDemand(now time.Time) {
	if quicProbeCeiling.Load() <= 0 {
		return
	}
	n := now.UnixNano()
	if at := m.demandAt.Load(); n-at < int64(time.Second) || !m.demandAt.CompareAndSwap(at, n) {
		return
	}
	if ac := m.current.Load(); ac != nil {
		if c, ok := ac.conn.(*https3Carrier); ok {
			c.demand.touch(now)
		}
	}
}

// 封锁快速切换 (Solomon reconnect track, "survives a QUIC block" with a time; built in, on by default (builtin.go); lab env
// CUVEN_STALL_TCP_LEG=1, app 实验性功能's stall-tcp-leg): the pre-dial a QUIC stall starts beside its confirming probe
// dials the relay's TCP carrier too, even on a network where QUIC worked. Without it that pre-dial is QUIC alone, so
// when the network starts dropping UDP the swap waits for the failed QUIC legs and then the usual race's head start
// before TCP is even dialled (in process, 80 ms path: about 2.8 s from the block to the next answer). The pre-dial's
// existing bound holds: at most one speculative TCP connection per network per 60 s, closed when unused.
var stallTCPLeg atomic.Bool

// EnableStallTCPLeg turns 封锁快速切换 on or off for stalls from now on.
func EnableStallTCPLeg(on bool) { stallTCPLeg.Store(on) }

// term-watch (lab env CUVEN_TERM_WATCH=1, part of the app's block-switch; built in, on by default; ported from the archived
// ipblock prototype 92ac8842's EnableTermWatch): a TCP-TERM connection's sends (its CONNECT request, the app's bytes)
// arm the stall watchdog as an envelope does. In shipped 标准 new TCP connections ride TCP-TERM streams, which bypass
// the carrier manager's send bookkeeping, so a network that starts dropping UDP is never seen as a stall: in the lab
// (cuven-matrix measure block, n=1 each) 标准 had not left HTTP/3 22.7 s and 30 s after the block.
var termWatch atomic.Bool

// EnableTermWatch makes TCP-TERM connections' sends arm the stall watchdog.
func EnableTermWatch(on bool) { termWatch.Store(on) }

// noteTermSend is called when a TCP-TERM connection sends towards the relay.
func (m *carrierManager) noteTermSend() {
	// A manager without a watchdog (one that was never started: the speculative tests' bare manager) has no stall
	// to arm. Since term-watch became a built-in default this path runs there too, and dereferenced nil.
	if m != nil && m.watchdog != nil && termWatch.Load() {
		m.watchdog.NoteSend()
	}
}

// EnableOrderedRetransmit makes this process's QUIC connections retransmit a stream's lost data lowest offset first
// (quic-go patch 48, cuven_retransmit.go): the client's side of the relay's -ordered-retransmit, for a TCP-TERM
// upload across a path migration. Built in since R21 (orderedRetransmit, CUVEN_LAB_OFF name "ordered-retransmit").
func EnableOrderedRetransmit(on bool) {
	orderedRetransmit.Store(on)
	quic.SetOrderedStreamRetransmission(on)
}

// orderedRetransmit is the built-in's switch (builtin.go): the fork's own switch is process-wide and has no
// *atomic.Bool to put in builtinSwitches, so init copies this one into it. Process-wide also means a Rome session
// in the same process orders its stream retransmissions the same way: no wire change, only the order in which a
// sender resends its own lost STREAM frames.
var orderedRetransmit atomic.Bool

// applyOrderedRetransmit gives the fork the built-in's state.
func applyOrderedRetransmit() { quic.SetOrderedStreamRetransmission(orderedRetransmit.Load()) }

// pathProber is a carrier that can send one probe on a path event (the HTTPS/3 carrier, quic-go patch 58).
type pathProber interface{ probeNow() }

// probePathEvent asks the current carrier for one probe. networkChanged calls it when the OS reports a usable
// network and either the previous report had none (the outage's end, on the same Wi-Fi too) or the interface or
// the network changed; a report that only changed cost or family flags asks for nothing (R21 stealth-2). quic-go
// sends the probe only if the connection is in PTO backoff with data outstanding, and at most once per PTO
// interval, so an event on a healthy connection puts nothing on the wire.
func (m *carrierManager) probePathEvent() {
	if !probeOnHeard.Load() {
		return
	}
	if ac := m.current.Load(); ac != nil {
		if p, ok := ac.conn.(pathProber); ok {
			p.probeNow()
			m.pathProbes.Add(1)
		}
	}
}

func (s *https3Carrier) probeNow() {
	if s.conn != nil {
		s.conn.ProbeNow()
	}
}
