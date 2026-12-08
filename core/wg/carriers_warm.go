package wg

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// Warm standby path (R18 robustness, handover; prototype, DEFAULT OFF, no gomobile entry yet).
//
// A phone that leaves Wi-Fi usually has cellular up the whole time, and the system moves its default route late:
// seconds into a Wi-Fi path that already loses a third of its packets. Every single-path client (WireGuard,
// Hysteria 2, TUIC, and Solomon today) rides those seconds out and acts only on the route change. With a standby
// path set (Tunnel.SetStandbyPath: the other interface the OS reports as available) and the switch on, the
// HTTPS/3 carrier
//
//   - validates the standby path ahead of time as a second QUIC path (netpath.QUICConn.Prepare: the migration's
//     own probe, sent early), when the active path shows risk (WarmOnRisk) or always, refreshed every warmRefresh
//     (WarmAlways);
//   - moves to it by QUIC connection migration as soon as the active path is persistently lossy (warmSup.observe),
//     without waiting for the OS; the connection, and with it every TCP-TERM stream and the WireGuard session,
//     survives, which a redial on the standby path does not give;
//   - on the OS's own path change (NetworkChanged onto the standby interface) switches without the probe round
//     trip and without the relay's validation round trip, because both were done ahead (netpath warm.go).
//
// While the carrier runs on the standby path and the OS still reports the first one as primary, the tunnel is
// "hedged": it probes the primary path after warmReturnAfter (then with doubling backoff) and returns when three
// probes in a row are answered.
//
// Bounds: never onto a path in Low Data Mode (Hint.Constrained); one early switch needs a validation at most
// warmSwitchFresh old, so the tunnel never moves onto a path that did not answer just now; a carrier opens at most
// netpath.MaxPaths sockets in its life, which bounds the moves between two redials.
//
// Cost: WarmOnRisk sends nothing on the standby interface until the active path shows loss. WarmAlways sends one
// probe exchange (two padded datagrams each way) every warmRefresh on the standby interface: on cellular that keeps
// the radio from going idle, so it is the measurement mode, not a proposal.

// The warm standby modes (EnableWarmStandby).
const (
	WarmOff    = 0
	WarmOnRisk = 1
	WarmAlways = 2
)

var warmMode atomic.Int32

// EnableWarmStandby sets the warm standby mode (default WarmOff). Read at each supervisor tick.
func EnableWarmStandby(mode int) { warmMode.Store(int32(mode)) }

const (
	// warmTick is the supervisor's sampling period while a standby path is set and the mode is on.
	warmTick = 100 * time.Millisecond
	// warmSlots is the loss window in ticks (600 ms).
	warmSlots = 6
	// warmStormPackets and warmLossyPackets are the least packets in the window for the two triggers; warmBadLoss
	// the loss share that makes a window bad, warmRiskLoss the share that arms the standby path.
	warmStormPackets = 60
	warmLossyPackets = 12
	warmBadLoss      = 0.25
	warmRiskLoss     = 0.10
	// warmRiskHold keeps the standby path validated this long after the last risk signal.
	warmRiskHold = 30 * time.Second
	// warmRefresh is the age at which an armed standby path is probed again.
	warmRefresh = 15 * time.Second
	// warmSwitchFresh is the oldest validation an early switch accepts.
	warmSwitchFresh = 2 * time.Second
	// warmWant is how long a trigger stays wanted while the standby path is being validated.
	warmWant = 1500 * time.Millisecond
	// warmPrepareGap spaces validation attempts.
	warmPrepareGap = 250 * time.Millisecond
	// warmReturnAfter is the first try to return to the primary path after an early switch; it doubles up to
	// warmReturnMax.
	warmReturnAfter = 20 * time.Second
	warmReturnMax   = 5 * time.Minute
)

// WarmStats counts the warm standby path's outcomes, process-wide.
type WarmStats struct {
	Prepares        uint64 // standby validations started
	PrepareFailures uint64
	EarlySwitches   uint64 // moves to the standby path on the loss trigger, before the OS moved
	FastMigrations  uint64 // migrations that switched to a prepared path without probing (netpath)
	Returns         uint64 // returns to the primary path
	ReturnFailures  uint64 // return attempts whose probes went unanswered
}

var warmCounters struct{ prepares, prepareFailures, early, returns, returnFailures atomic.Uint64 }

// ReadWarmStats returns the counters.
func ReadWarmStats() WarmStats {
	return WarmStats{
		Prepares: warmCounters.prepares.Load(), PrepareFailures: warmCounters.prepareFailures.Load(),
		EarlySwitches: warmCounters.early.Load(), FastMigrations: netpath.WarmSwitches(),
		Returns: warmCounters.returns.Load(), ReturnFailures: warmCounters.returnFailures.Load(),
	}
}

// warmCarrier is a carrier that can validate a second path ahead of a migration: the HTTPS/3 carrier.
type warmCarrier interface {
	prepare(ctx context.Context, hint netpath.Hint) error
	prepared(hint netpath.Hint) (time.Duration, bool)
	dropStandby()
}

func (s *https3Carrier) prepare(ctx context.Context, hint netpath.Hint) error {
	if s.ctx.Err() != nil {
		return context.Canceled
	}
	return s.qc.Prepare(ctx, hint)
}

func (s *https3Carrier) prepared(hint netpath.Hint) (time.Duration, bool) { return s.qc.Prepared(hint) }

func (s *https3Carrier) dropStandby() { s.qc.DropStandby() }

// warmManager is the manager's side.
type warmManager struct {
	hint atomic.Pointer[netpath.Hint]
	// ch wakes the supervisor: the standby path changed, or a validation finished.
	ch        chan struct{}
	preparing atomic.Bool
	// returnOK is the outcome of the last return probes.
	returnOK atomic.Bool
}

// SetStandbyPath tells the tunnel which other physical path the OS reports as available now (cellular while Wi-Fi
// is primary), or with an unavailable hint that there is none. It never blocks.
func (t *Tunnel) SetStandbyPath(h netpath.Hint) {
	if t.mgr == nil {
		return
	}
	if !h.Available {
		t.mgr.warm.hint.Store(nil)
	} else {
		t.mgr.warm.hint.Store(&h)
	}
	post(t.mgr.warm.ch)
}

// warmSlot is one tick's packet counts: sent and lost on the way to the relay, received and missing on the way
// back.
type warmSlot struct{ sent, lost, rcvd, missing uint64 }

// warmSup is the supervisor's side.
type warmSup struct {
	timer *time.Timer
	// carrier is the carrier the samples belong to; prev its counters at the last tick.
	carrier *activeCarrier
	prev    warmSlot
	slots   [warmSlots]warmSlot
	// lossy is whether each of the last 2·warmSlots windows was lossy (newest last).
	lossy [2 * warmSlots]bool
	ticks int

	riskUntil   time.Time
	wantUntil   time.Time
	lastPrepare time.Time
	// hedged: the carrier runs on the standby path while the OS reports primary as its path.
	hedged        bool
	primary       netpath.Hint
	returnAt      time.Time
	returnBackoff time.Duration
	returning     bool
}

func share(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole)
}

// observe adds one tick's counters and judges the window. bad: move now. risk: validate the standby path.
//
// bad is either a loss storm (at least warmStormPackets in the window, warmBadLoss of them lost, in either
// direction) or a lossy collapse (a sender that loss already slowed sends too little for the storm rule: at least
// warmLossyPackets with warmBadLoss lost, in this window and in the one before it, 1.2 s in all). A burst that a
// congestion controller's overshoot loses lasts about one round trip and fills neither rule on a path under about
// 150 ms; steady random loss of 10 % stays under warmBadLoss at any rate that fills the storm rule.
func (w *warmSup) observe(ac *activeCarrier, st carrierStats) (bad, risk bool) {
	cur := warmSlot{sent: st.packetsSent, lost: st.packetsLost, rcvd: st.packetsReceived, missing: st.packetsMissing}
	if w.carrier != ac {
		w.resetSamples()
		w.carrier, w.prev = ac, cur
		return false, false
	}
	sub := func(a, b uint64) uint64 {
		if a < b {
			return 0
		}
		return a - b
	}
	slot := warmSlot{sub(cur.sent, w.prev.sent), sub(cur.lost, w.prev.lost), sub(cur.rcvd, w.prev.rcvd), sub(cur.missing, w.prev.missing)}
	w.prev = cur
	copy(w.slots[:], w.slots[1:])
	w.slots[warmSlots-1] = slot
	w.ticks++
	var sum warmSlot
	for _, s := range w.slots {
		sum.sent += s.sent
		sum.lost += s.lost
		sum.rcvd += s.rcvd
		sum.missing += s.missing
	}
	down := sum.rcvd + sum.missing
	lossUp, lossDown := share(sum.lost, sum.sent), share(sum.missing, down)
	storm := (sum.sent >= warmStormPackets && lossUp >= warmBadLoss) || (down >= warmStormPackets && lossDown >= warmBadLoss)
	lossy := (sum.sent >= warmLossyPackets && lossUp >= warmBadLoss) || (down >= warmLossyPackets && lossDown >= warmBadLoss)
	copy(w.lossy[:], w.lossy[1:])
	w.lossy[len(w.lossy)-1] = lossy
	bad = storm || (lossy && w.lossy[len(w.lossy)-1-warmSlots])
	risk = bad || (sum.sent >= warmLossyPackets && lossUp >= warmRiskLoss) || (down >= warmLossyPackets && lossDown >= warmRiskLoss)
	return bad, risk
}

func (w *warmSup) resetSamples() {
	w.carrier, w.prev, w.ticks = nil, warmSlot{}, 0
	w.slots = [warmSlots]warmSlot{}
	w.lossy = [2 * warmSlots]bool{}
	w.wantUntil = time.Time{}
}

// startPrepare validates hint's path off the supervisor and wakes it when done.
func (m *carrierManager) startPrepare(ctx context.Context, s *supervisor, wc warmCarrier, hint netpath.Hint, tries int) {
	if !m.warm.preparing.CompareAndSwap(false, true) {
		return
	}
	s.warm.lastPrepare = time.Now()
	crash.Go("wg/carriers_warm prepare", func() {
		ok := true
		for i := range tries {
			warmCounters.prepares.Add(1)
			if err := wc.prepare(ctx, hint); err != nil {
				warmCounters.prepareFailures.Add(1)
				ok = false
				break
			}
			if i+1 < tries {
				select {
				case <-ctx.Done():
				case <-time.After(300 * time.Millisecond):
				}
			}
		}
		m.warm.returnOK.Store(ok)
		m.warm.preparing.Store(false)
		post(m.warm.ch)
	})
}

// handleWarm is the warm standby tick: sample the active path, keep the standby path validated while armed, move
// on the trigger, and bring a hedged tunnel back.
func (m *carrierManager) handleWarm(ctx context.Context, s *supervisor) {
	stopTimer(&s.warm.timer)
	w := &s.warm
	mode := int(warmMode.Load())
	h := m.warm.hint.Load()
	ac := m.current.Load()
	var wc warmCarrier
	if ac != nil {
		wc, _ = ac.conn.(warmCarrier)
	}
	if mode == WarmOff || (h == nil && !w.hedged) {
		if wc != nil && !m.warm.preparing.Load() && w.carrier != nil {
			wc.dropStandby()
		}
		w.resetSamples()
		return // no timer: SetStandbyPath wakes the supervisor again
	}
	w.timer = time.NewTimer(warmTick)
	if wc == nil || !m.pathUsable() {
		w.resetSamples()
		return
	}
	now := time.Now()
	primary := m.currentHint()
	if w.hedged && (ac.path.SameInterface(primary) || w.carrier != ac) {
		// The OS moved to the standby interface itself, or the carrier was replaced: the normal state again.
		w.hedged, w.returning = false, false
	}
	if w.hedged {
		m.warmReturn(ctx, s, ac, wc, now)
		return
	}
	if h == nil {
		return
	}
	standby := *h
	if standby.Constrained() || standby.SameInterface(ac.path) || !m.endpointSupported(m.currentEndpoint(), standby) {
		w.resetSamples()
		w.carrier = ac
		return
	}
	bad, risk := w.observe(ac, ac.conn.stats())
	if risk {
		w.riskUntil = now.Add(warmRiskHold)
	}
	if bad {
		w.wantUntil = now.Add(warmWant)
	}
	want := now.Before(w.wantUntil)
	armed := mode == WarmAlways || now.Before(w.riskUntil)
	age, ok := wc.prepared(standby)
	if want && ok && age <= warmSwitchFresh {
		if err := m.migrate(ctx, ac, standby); err == nil {
			warmCounters.early.Add(1)
			m.migrations.Add(1)
			m.pathChanged(s)
			drain(m.stallCh)
			w.hedged, w.primary = !standby.SameInterface(primary), primary
			w.returnBackoff = warmReturnAfter
			w.returnAt = now.Add(jitter(w.returnBackoff))
			w.resetSamples()
			w.carrier = ac
		}
		return
	}
	if (want && (!ok || age > warmSwitchFresh)) || (armed && (!ok || age > warmRefresh)) {
		if now.Sub(w.lastPrepare) >= warmPrepareGap {
			m.startPrepare(ctx, s, wc, standby, 1)
		}
	}
}

// warmReturn brings a hedged tunnel back to the primary path once it answers three probes in a row.
func (m *carrierManager) warmReturn(ctx context.Context, s *supervisor, ac *activeCarrier, wc warmCarrier, now time.Time) {
	w := &s.warm
	if m.warm.preparing.Load() {
		return
	}
	if !w.returning {
		if now.Before(w.returnAt) || !w.primary.Available || s.throttle.trial != nil {
			return
		}
		w.returning = true
		m.startPrepare(ctx, s, wc, w.primary, 3)
		return
	}
	w.returning = false
	rearm := func() {
		warmCounters.returnFailures.Add(1)
		w.returnBackoff = min(2*w.returnBackoff, warmReturnMax)
		w.returnAt = now.Add(jitter(w.returnBackoff))
	}
	if !m.warm.returnOK.Load() {
		rearm()
		return
	}
	if age, ok := wc.prepared(w.primary); !ok || age > warmSwitchFresh {
		rearm()
		return
	}
	if err := m.migrate(ctx, ac, w.primary); err != nil {
		rearm()
		return
	}
	warmCounters.returns.Add(1)
	m.migrations.Add(1)
	m.pathChanged(s)
	w.hedged = false
	w.resetSamples()
	w.carrier = ac
}
