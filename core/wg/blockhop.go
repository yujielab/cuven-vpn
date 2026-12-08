package wg

import (
	"context"
	mrand "math/rand/v2"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// Block recovery (R18 robustness, sub-track ipblock). Three switches, all off by default; with all off nothing
// here runs and every decision is today's.
//
// EnableBlockHop, "reactive hop": when a stall of the HTTPS/3 carrier is confirmed, the QUIC connection probes
// several new paths at once (netpath.QUICConn.HopRace) and moves to the first that validates:
//
//   - a fresh socket to the address and port in use (today's migration);
//   - the same address on other UDP ports, when the relay granted hop and advertised a redirected range (hr);
//   - the relay's hop addresses in its routed /64 (v6p), when the connection is on IPv6;
//   - the relay's other addresses of the same family (the endpoint's other A or AAAA records), on the same port.
//     That path validates only when the address reaches the same relay process (a second address of one host);
//     another relay answers nothing the connection knows and the racer fails.
//
// The connection, its streams (TCP 加速's terminated connections among them) and the WireGuard session move with
// it: no new handshake, nothing reset. While it is on, the client asks the relay for hop (NEG bit 7). When no path
// validates and the relay has other addresses, the reconnect that follows tries the address that stalled last and
// drops the pre-dial to it.
//
// EnableTermWatch: a terminated connection's sends (its CONNECT request and what the app writes) arm the stall
// watchdog as WireGuard envelopes do. Without it a tunnel whose traffic is all terminated has no outstanding send
// when the path dies, and only the periodic health probe notices (measured: 12 s against 0.2 s).
//
// EnableSilenceProbe: when packets were arriving steadily and then none arrives for max(250 ms, 3·SRTT), jittered
// by up to +50 %, one relay probe is sent, which arms the watchdog. A download whose path dies is otherwise silent
// from the client's side: it has sent nothing that waits for an answer. This adds one small packet after a burst
// ends (and its answer): a timing regularity the jitter blurs but does not remove.
//
// EnableBlockHopEarly, with EnableBlockHop: the race starts at the watchdog's suspicion (a send unanswered for
// about 1.5 RTT) instead of at the confirmed stall (1 s and a probe later). A second probe goes out on the path in
// use at the same moment, and the connection moves only if a new path validates while the old one stays silent
// through that probe's round trip too; if anything arrives on the old path, the race is abandoned and nothing
// moves. The price is a move that a confirmed stall would not have made, when the send and the second probe are
// both lost on a path that still works: the connection then usually lands on a fresh socket to the same address.
var (
	blockHop      atomic.Bool
	blockHopEarly atomic.Bool
	termWatch     atomic.Bool
	silenceProbe  atomic.Bool
)

// EnableBlockHopEarly turns the race at suspicion on or off (it does nothing without EnableBlockHop).
func EnableBlockHopEarly(on bool) { blockHopEarly.Store(on) }

// EnableBlockHop turns the reactive hop on or off for tunnels started afterwards (and stalls handled afterwards).
func EnableBlockHop(on bool) { blockHop.Store(on) }

// EnableTermWatch makes terminated connections' sends arm the stall watchdog.
func EnableTermWatch(on bool) { termWatch.Store(on) }

// EnableSilenceProbe turns the probe after a sudden receive silence on or off for tunnels started afterwards.
func EnableSilenceProbe(on bool) { silenceProbe.Store(on) }

// BlockHopStats counts the reactive hop's outcomes since the process started.
type BlockHopStats struct {
	// Races is the confirmed stalls that raced new paths; Same, Port and Address the races won by the same address
	// and port, another port, and another address; Failed those no path won.
	Races, Same, Port, Address, Failed uint64
	// EarlyRaces is the suspicions that raced (EnableBlockHopEarly); EarlyMoved those that moved the connection (also
	// counted in Same, Port or Address); EarlyAlive those abandoned because the old path answered.
	EarlyRaces, EarlyMoved, EarlyAlive uint64
	// SilenceProbes is the probes EnableSilenceProbe sent.
	SilenceProbes uint64
}

var blockHopCounters struct {
	races, same, port, address, failed, silence, early, earlyMoved, earlyAlive atomic.Uint64
}

// ReadBlockHopStats returns the counters.
func ReadBlockHopStats() BlockHopStats {
	return BlockHopStats{Races: blockHopCounters.races.Load(), Same: blockHopCounters.same.Load(),
		Port: blockHopCounters.port.Load(), Address: blockHopCounters.address.Load(),
		Failed: blockHopCounters.failed.Load(), SilenceProbes: blockHopCounters.silence.Load(),
		EarlyRaces: blockHopCounters.early.Load(), EarlyMoved: blockHopCounters.earlyMoved.Load(),
		EarlyAlive: blockHopCounters.earlyAlive.Load()}
}

const (
	// hopRacers bounds the paths one race probes: the relay's QUIC stack follows at most three new paths at a time
	// (netpath.QUICConn.HopRace).
	hopRacers = 3
	// hopGrace is how long a more preferred path may still validate after a less preferred one did.
	hopGrace = 30 * time.Millisecond
	// raceMemory is how long after a race the next one waits: the relay's QUIC stack follows three new paths at a
	// time and forgets one 5 s after its last packet, so racers that reached it would shut a second race out.
	raceMemory = 5500 * time.Millisecond
	// stalledFor is how long the address a stall was confirmed on goes last in the reconnect's order.
	stalledFor = time.Minute
)

// blockHopFeatures asks the relay for hop while the reactive hop is on.
func blockHopFeatures(f cuventransport.ClientFeatures) cuventransport.ClientFeatures {
	if blockHop.Load() {
		f.Bits = f.Bits.With(cuventransport.NegHop)
	}
	return f
}

// stalledEndpoint is the relay address the latest confirmed stall happened on.
type stalledEndpoint struct {
	endpoint netip.AddrPort
	at       time.Time
}

// hopTargets lists where c's connection may move, most preferred first.
func (m *carrierManager) hopTargets(c *https3Carrier) []netip.AddrPort {
	m.endpointsMu.Lock()
	endpoints := append([]netip.AddrPort(nil), m.endpoints...)
	m.endpointsMu.Unlock()
	return planHopTargets(c.qc.Target(), c.qc.Remote(), c.features.X, endpoints, mrand.Uint32)
}

// planHopTargets is hopTargets' order: the target in use (a fresh socket to it), then hop ports of its address and
// a hop address in the relay's /64 when the relay granted hop (x), then the relay's other addresses of the dialed
// family (endpoints), hopRacers in all. current is where the connection sends now, remote where it was dialed;
// index draws the hop indices.
func planHopTargets(current, remote netip.AddrPort, x cuventransport.RelayExtras, endpoints []netip.AddrPort, index func() uint32) []netip.AddrPort {
	targets := []netip.AddrPort{current}
	add := func(t netip.AddrPort) bool {
		for _, have := range targets {
			if have == t {
				return false
			}
		}
		if !t.IsValid() || t.Port() == 0 || t.Addr().Is4() != remote.Addr().Is4() || len(targets) >= hopRacers {
			return false
		}
		targets = append(targets, t)
		return true
	}
	var others []netip.AddrPort
	for _, e := range endpoints {
		if e.Addr() != current.Addr() && e.Addr().Is4() == remote.Addr().Is4() {
			others = append(others, e)
		}
	}
	if x.Granted.Has(cuventransport.NegHop) && x.HopSecret != ([cuventransport.HopSecretSize]byte{}) {
		secret := x.HopSecret[:]
		// One hop port when another address is a candidate too, two otherwise.
		ports := 2
		if len(others) > 0 {
			ports = 1
		}
		if r := x.HopPorts; r.First != 0 && r.First <= r.Last {
			for range 8 {
				if ports == 0 {
					break
				}
				if p := netpath.HopPort(r.First, r.Last, secret, index()); p != 0 && add(netip.AddrPortFrom(current.Addr(), p)) {
					ports--
				}
			}
		}
		if x.V6Prefix.IsValid() && remote.Addr().Is6() {
			add(netip.AddrPortFrom(netpath.HopAddress(x.V6Prefix, secret, index()), remote.Port()))
		}
	}
	for _, e := range others {
		add(e)
	}
	return targets
}

// blockHopStall handles a confirmed stall of ac with the reactive hop. hopped: the connection moved and works;
// tried: paths were raced (so today's single migration, which is one of them, need not run again).
func (m *carrierManager) blockHopStall(ctx context.Context, ac *activeCarrier) (hopped, tried bool) {
	if !blockHop.Load() {
		return false, false
	}
	now := time.Now()
	m.stalled.Store(&stalledEndpoint{endpoint: m.currentEndpoint(), at: now})
	c, ok := ac.conn.(*https3Carrier)
	if !ok || c.ctx.Err() != nil {
		return false, false
	}
	targets := m.hopTargets(c)
	if len(targets) < 2 {
		return false, false
	}
	if since := time.Duration(now.UnixNano() - m.lastRace.Load()); since >= 0 && since < raceMemory {
		// The relay still remembers the last race's paths and would ignore new ones.
		return false, false
	}
	m.lastRace.Store(now.UnixNano())
	srtt := ac.conn.stats().srtt
	budget := min(max(5*srtt, 600*time.Millisecond), 3*time.Second)
	hint := m.currentHint()
	ac.migrateCalls++
	blockHopCounters.races.Add(1)
	current := c.qc.Target()
	target, err := c.qc.HopRace(ctx, hint, targets, budget, hopGrace)
	if err != nil {
		blockHopCounters.failed.Add(1)
		return false, true
	}
	m.hopWon(ac, hint, current, target)
	return true, true
}

// hopWon is the bookkeeping after ac's connection moved from current to target on hint's path.
func (m *carrierManager) hopWon(ac *activeCarrier, hint netpath.Hint, current, target netip.AddrPort) {
	ac.path = hint
	m.carrierMoved()
	m.freshAt.Store(time.Now().UnixNano())
	switch {
	case target == current:
		blockHopCounters.same.Add(1)
		m.stalled.Store(nil)
	case target.Addr() == current.Addr():
		blockHopCounters.port.Add(1)
	default:
		blockHopCounters.address.Add(1)
		// Later reconnects start with the address that works.
		m.endpointsMu.Lock()
		for _, e := range m.endpoints {
			if e.Addr() == target.Addr() {
				m.endpoint = e
			}
		}
		m.endpointsMu.Unlock()
	}
}

// blockHopSuspect is EnableBlockHopEarly's race at the watchdog's suspicion. It reports whether the connection
// moved. It blocks the supervisor for at most max(300 ms, 3·SRTT) plus the grace.
func (m *carrierManager) blockHopSuspect(ctx context.Context) bool {
	if !blockHop.Load() || !blockHopEarly.Load() {
		return false
	}
	// Only the watchdog's own suspicion counts (a send is outstanding), never the OS's path-risk hint.
	ac := m.current.Load()
	if ac == nil || !m.pathUsable() || !m.watchdog.Armed() {
		return false
	}
	c, ok := ac.conn.(*https3Carrier)
	if !ok || c.ctx.Err() != nil {
		return false
	}
	targets := m.hopTargets(c)
	if len(targets) < 2 {
		return false
	}
	srtt := ac.conn.stats().srtt
	hint := m.currentHint()
	current := c.qc.Target()
	// The old path's second chance, sent beside the racers' probes: only its own acknowledgment counts as the old
	// path answering (the connection's packet count also rises with the racers' answers).
	token, ack, done := m.newProbeWaiter()
	defer done()
	if _, err := m.send(ac, cuventransport.Probe, token[:]); err != nil {
		return false
	}
	wait := max(3*srtt, 300*time.Millisecond)
	race, err := c.qc.StartHopRace(ctx, hint, targets, wait)
	if err != nil {
		return false
	}
	m.lastRace.Store(time.Now().UnixNano())
	ac.migrateCalls++
	blockHopCounters.early.Add(1)
	alive := false
	select {
	case <-ack:
		alive = true
	case <-race.Validated():
	case <-race.Done():
	case <-ctx.Done():
	case <-ac.conn.done():
	}
	if !alive {
		// The old path gets as long as the racers took, and a little more, to answer its probe.
		timer := time.NewTimer(max(srtt/2, 40*time.Millisecond))
		select {
		case <-ack:
			alive = true
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
	}
	if alive {
		blockHopCounters.earlyAlive.Add(1)
		race.Abandon()
		return false
	}
	target, err := race.Switch(0)
	if err != nil {
		return false
	}
	m.stalled.Store(&stalledEndpoint{endpoint: m.currentEndpoint(), at: time.Now()})
	blockHopCounters.earlyMoved.Add(1)
	m.hopWon(ac, hint, current, target)
	return true
}

// hasOtherAddress reports whether the relay has an address other than the current one.
func (m *carrierManager) hasOtherAddress() bool {
	m.endpointsMu.Lock()
	defer m.endpointsMu.Unlock()
	for _, e := range m.endpoints {
		if e != m.endpoint {
			return true
		}
	}
	return false
}

// stalledLast moves the address the latest confirmed stall happened on to the end of candidates, while the reactive
// hop is on and the stall is recent.
func (m *carrierManager) stalledLast(candidates []netip.AddrPort) []netip.AddrPort {
	st := m.stalled.Load()
	if st == nil || !blockHop.Load() || len(candidates) < 2 {
		return candidates
	}
	if age := time.Since(st.at); age < 0 || age > stalledFor {
		return candidates
	}
	out := make([]netip.AddrPort, 0, len(candidates))
	last := false
	for _, c := range candidates {
		if c == st.endpoint {
			last = true
			continue
		}
		out = append(out, c)
	}
	if last {
		out = append(out, st.endpoint)
	}
	return out
}

// noteTermSend is called when a terminated connection sends towards the relay (its CONNECT request, the app's
// bytes): with EnableTermWatch it arms the stall watchdog as an envelope does.
func (m *carrierManager) noteTermSend() {
	if termWatch.Load() {
		m.watchdog.NoteSend()
	}
}

// watchSilence is EnableSilenceProbe's loop: it ends with ctx.
func (m *carrierManager) watchSilence(ctx context.Context) {
	const (
		tick = 50 * time.Millisecond
		// busy is the arrival rate (packets per tick, smoothed) above which a sudden silence is worth a probe:
		// about 60 packets per second.
		busy = 3.0
	)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	last := m.received()
	var rate, before float64
	var quiet, wait time.Duration
	fired := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := m.received()
		delta := now - last
		last = now
		if delta > 0 {
			rate = rate*0.8 + float64(delta)*0.2
			quiet, fired = 0, false
			continue
		}
		if quiet == 0 {
			before = rate
			srtt := time.Duration(m.lastSRTT.Load())
			wait = max(250*time.Millisecond, 3*srtt)
			wait += time.Duration(mrand.Int64N(int64(wait)/2 + 1))
		}
		quiet += tick
		rate *= 0.8
		if fired || before < busy || quiet < wait {
			continue
		}
		fired = true
		if ac := m.current.Load(); ac != nil && m.pathUsable() {
			blockHopCounters.silence.Add(1)
			m.sendProbe()
		}
	}
}
