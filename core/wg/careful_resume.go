package wg

import (
	"github.com/yujielab/cuven-vpn/core/internal/idletick"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
)

// DESIGN19 LOSSY-5 / REL-4 part 2, client half: careful resume of the HTTPS/3 carrier's upload controller. After a
// reconnect (a new carrier connection) or a path migration onto a network this relay was used on recently, the new
// connection starts from the window and smoothed RTT the last one measured there instead of slow start from the
// initial window: quic-go patch 12 (NewReno) and the LOSSY-5 fork extension (patch 19 controllers: NewReno, BBRv1).
// The jump is half the remembered window, paced, taken only once the new path's smoothed RTT is within a factor of
// two of the remembered one, and retreats on a loss in the unvalidated flight (draft-ietf-tsvwg-careful-resume).
// Inner TCP flows are untouched: WireGuard's session lives above the carrier and survives the swap.
//
// What is remembered: per (relay endpoint, netpath.Hint.Key) the largest window of the last few seconds in which the
// connection delivered data, with the smoothed RTT then; in memory only, at most resumeEntries, for resumeTTL. Never
// persisted, never sent.

// carefulResumeOff is SetCarefulResume's switch, inverted so the zero value is the default (on).
var carefulResumeOff atomic.Bool

// SetCarefulResume turns careful resume of the carrier's controller on reconnect and same-network migration on or
// off (default on). Off, new connections start from the initial window as before, and the memory is cleared.
func SetCarefulResume(on bool) {
	carefulResumeOff.Store(!on)
	if !on {
		resumeMem.clear()
	}
}

// CarefulResume reports whether careful resume is on.
func CarefulResume() bool { return !carefulResumeOff.Load() }

const (
	// resumeTTL: a remembered window older than this is not used. Long enough to cover a wake from sleep or a
	// short outage; short enough that the path is likely still the same.
	resumeTTL = 10 * time.Minute
	// resumeEntries bounds the memory.
	resumeEntries = 64
	// resumeSampleEvery and resumeHold: the sampler reads the window every resumeSampleEvery and remembers the
	// largest of the last resumeHold in which data was acknowledged, so a collapse at the start of an outage does
	// not overwrite a good window.
	resumeSampleEvery = time.Second
	resumeHold        = 8 * time.Second
	// resumeRearmFor: a controller installed this soon after the connection started (patch 19 restarts it, which
	// drops an armed resume) is armed again.
	resumeRearmFor = 15 * time.Second
	// resumeMinWindow: windows at or below this (quic-go's initial window) are not worth remembering.
	resumeMinWindow = 32 * 1252
)

type resumeKey struct {
	endpoint netip.AddrPort
	network  string
}

type resumeSample struct {
	cwnd uint64
	rtt  time.Duration
	at   time.Time
}

type resumeMemory struct {
	mu sync.Mutex
	m  map[resumeKey]resumeSample
}

var resumeMem = &resumeMemory{m: make(map[resumeKey]resumeSample)}

func (r *resumeMemory) clear() {
	r.mu.Lock()
	clear(r.m)
	r.mu.Unlock()
}

func (r *resumeMemory) put(k resumeKey, s resumeSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[k]; !ok && len(r.m) >= resumeEntries {
		var oldest resumeKey
		var at time.Time
		for key, v := range r.m {
			if at.IsZero() || v.at.Before(at) {
				oldest, at = key, v.at
			}
		}
		delete(r.m, oldest)
	}
	r.m[k] = s
}

func (r *resumeMemory) get(k resumeKey, now time.Time) (resumeSample, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.m[k]
	if !ok || now.Sub(s.at) > resumeTTL || now.Before(s.at) {
		return resumeSample{}, false
	}
	return s, true
}

// carrierResume is one HTTPS/3 carrier connection's careful-resume state: the relay endpoint and the network it is
// on now (changed by a migration).
type carrierResume struct {
	endpoint netip.AddrPort
	network  atomic.Pointer[string]
	started  time.Time
	// idle and wait, when set, park the sampler while the tunnel is idle (https3Options.innerIdle, innerWait).
	idle func() bool
	wait func(done <-chan struct{}) bool
	// park, when set, replaces wait: it also returns at each keepalive the idle tunnel sends (inner false), and the
	// parked sampler takes one sample then, so a carrier that still delivers keeps its memory fresh.
	park func(done <-chan struct{}) (inner, ok bool)
}

func newCarrierResume(endpoint netip.AddrPort, network string) *carrierResume {
	r := &carrierResume{endpoint: endpoint, started: time.Now()}
	r.network.Store(&network)
	return r
}

func (r *carrierResume) key() resumeKey {
	return resumeKey{endpoint: r.endpoint, network: *r.network.Load()}
}

// lookup returns the remembered window and RTT for the current network.
func (r *carrierResume) lookup() (uint64, time.Duration, bool) {
	if r == nil || !CarefulResume() {
		return 0, 0, false
	}
	s, ok := resumeMem.get(r.key(), time.Now())
	if !ok {
		return 0, 0, false
	}
	return s.cwnd, s.rtt, true
}

// configure sets the quic-go hooks on a client config: patch 12's CarefulResume for the connection's start and
// ResumeOnMigration for a migration (the network the carrier is moving to was set by setNetwork first).
func (r *carrierResume) configure(c *quic.Config) {
	if r == nil || !CarefulResume() {
		return
	}
	c.CarefulResume = r.lookup
	c.ResumeOnMigration = func(_, _ net.Addr, _ uint64, _ time.Duration) (uint64, time.Duration, bool) {
		// The old path's window may already have collapsed (a migration away from a failing path): only what
		// was remembered for the new path's network counts, which for a rebind on the same network is the old
		// path's healthy window.
		return r.lookup()
	}
}

// setNetwork records the network the connection is moving to, before a migration; it returns the previous one.
func (r *carrierResume) setNetwork(network string) string {
	if r == nil {
		return ""
	}
	return *r.network.Swap(&network)
}

// rearm arms careful resume again after patch 19 restarted the controller early in the connection.
func (r *carrierResume) rearm(conn *quic.Conn) {
	if r == nil || conn == nil || time.Since(r.started) > resumeRearmFor {
		return
	}
	if cwnd, rtt, ok := r.lookup(); ok {
		conn.ArmCarefulResume(cwnd, rtt)
	}
}

// idleSampler is the built-in "idle-sampler" (builtin.go): on, the sampler parks while the tunnel is idle; off (the
// lab's CUVEN_LAB_OFF), it ticks every second for the carrier's whole life, as before R21.
var idleSampler atomic.Bool

// resumeSampleFires counts the client samplers' timer fires in this process (tests; an idle tunnel adds none).
var resumeSampleFires atomic.Uint64

// resumeStats is what the sampler reads of its connection.
type resumeStats struct {
	received uint64
	cwnd     uint64
	rtt      time.Duration
}

// sample runs while the carrier lives: it remembers the largest recent window of a delivering connection.
func (r *carrierResume) sample(done <-chan struct{}, conn *quic.Conn) {
	if r == nil || conn == nil {
		return
	}
	crash.Go("wg/careful_resume sample", func() {
		r.run(done, func() resumeStats {
			st := conn.ConnectionStats()
			return resumeStats{received: st.BytesReceived, cwnd: uint64(st.CongestionWindow), rtt: st.SmoothedRTT}
		})
	})
}

// run is the sampler over stats until done closes.
//
// While the tunnel is idle it holds no timer (R21 mobile-10): the tick woke the phone 3600 times an hour. It still
// samples once at each keepalive the idle tunnel sends, in that keepalive's wake: before R21 the ticks of an idle
// carrier that still heard from the relay kept its entry's time fresh, and without them an entry would expire
// resumeTTL after the last inner packet, so a carrier replaced after a long quiet spell on the same network would
// start from the initial window.
func (r *carrierResume) run(done <-chan struct{}, stats func() resumeStats) {
	var received uint64
	var best resumeSample
	tick := func(now time.Time) bool {
		if !CarefulResume() {
			return false
		}
		st := stats()
		// Something came back from the relay (its ACKs ride with it): the path works, so the window is
		// not an outage's.
		delivering := st.received > received
		received = st.received
		if !delivering || st.rtt <= 0 {
			return delivering
		}
		if now.Sub(best.at) > resumeHold || st.cwnd >= best.cwnd {
			best = resumeSample{cwnd: st.cwnd, rtt: st.rtt, at: now}
		}
		if best.cwnd > resumeMinWindow {
			resumeMem.put(r.key(), resumeSample{cwnd: best.cwnd, rtt: best.rtt, at: now})
		}
		return true
	}
	o := idletick.Options{Fires: &resumeSampleFires}
	if idleSampler.Load() {
		o.Idle, o.Wait = r.idle, r.wait
		if r.park != nil {
			o.Wait = func(done <-chan struct{}) bool {
				for {
					inner, ok := r.park(done)
					if !ok || inner {
						return ok
					}
					tick(time.Now()) // a keepalive left: one sample in its wake
				}
			}
		}
	}
	idletick.Run(done, resumeSampleEvery, o, tick)
}
