package cuventransport

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// DESIGN17 E4, the relay's hook: a session granted a downlink controller (NEG tcc: 断路器; bb3: BBRv3) gets it on its
// QUIC connection right after authorization, through quic-go patch 19's Conn.SetCongestionControl. The grant is
// sent only if the switch succeeded: a failed switch leaves the connection's controller as it was (the relay-wide
// -quic-cc, NewReno by default) and withdraws the bit from Relay-X, so the client never believes in a controller
// the relay is not running. Sessions that asked for nothing are not touched. Only HTTPS/3 sessions are granted a
// downlink controller at all (negotiateCarrier).

// DownlinkSwitch applies controller (NegTCC, NegBB3 or NegBB1) to an authorized session's connection. Contract: it is all or
// nothing. When it returns an error or panics, the connection must still run the controller it had before the call
// (patch 19's Conn.SetCongestionControl promises the same; third_party/quic-go/CUVEN.md row 19), because the relay
// then withdraws the grant and the session goes on with that controller. cuven-wg-relay sets it
// once patch 19 is in the fork (with agile's -tunnel-cc-allow deciding the offer); while it is nil every downlink
// grant is withdrawn, since no controller can be switched. Set it before the relay starts.
var DownlinkSwitch func(conn *quic.Conn, controller NegBit) error

// applyDownlinkCC switches conn to the downlink controller granted, if any, and returns the grant and headers to
// send: unchanged when the switch succeeded or nothing was granted, without the downlink bits otherwise.
func (h *relayHub) applyDownlinkCC(conn *quic.Conn, granted grant, headers relayHeaders) (grant, relayHeaders) {
	want := granted.bits & downlinkCC
	if want == 0 {
		return granted, headers
	}
	controller := NegTCC
	switch {
	case want.Has(NegBB3):
		controller = NegBB3
	case want.Has(NegBB1):
		controller = NegBB1
	}
	if controller == NegBB1 && bb1TrmLossTol(granted, h.tcpTerm != nil) {
		// The relay's -trm-cc losstol downlink rather than plain BBRv1 (the shipped 标准 client asks bb1, which used to
		// override it: 1.9 Mbit/s at 30 % loss). The grant stays: losstol is BBRv1 that pays the random loss back.
		noCC := granted
		noCC.bits &^= downlinkCC
		if h.applyTrmDownlink(conn, noCC) { // counted in cc_trm_losstol
			return granted, headers
		}
	}
	if DownlinkSwitch != nil && switchDownlink(conn, controller) == nil {
		switch controller {
		case NegBB3:
			h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierDownlinkBBR3 })
		case NegBB1:
			h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierDownlinkBBR1 })
		default:
			h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierDownlinkBreaker })
		}
		return granted, headers
	}
	h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierDownlinkWithdrawn })
	granted.bits &^= downlinkCC
	headers.x = relayExtrasHeader(h.negotiation, granted.bits)
	return granted, headers
}

// DownLossTolForBB1 (relay env CUVEN_R18_DOWN_LOSSTOL=1, off by default) makes a trm session's bb1 grant get the
// trm downlink's loss-tolerant controller (TrmLossTolerant, -trm-cc losstol) instead of plain BBRv1. Read when a
// session's downlink controller is installed.
var DownLossTolForBB1 = func() *atomic.Bool {
	var b atomic.Bool
	b.Store(os.Getenv("CUVEN_R18_DOWN_LOSSTOL") == "1")
	return &b
}()

// bb1TrmLossTol reports whether a bb1 grant gets the loss-tolerant controller: the switch is on, the session was
// granted trm on a relay serving TCP-TERM (tcpTerm), and the relay's trm downlink is the loss-tolerant one.
func bb1TrmLossTol(granted grant, tcpTerm bool) bool {
	return DownLossTolForBB1.Load() && tcpTerm && granted.bits.Has(NegTrm) && TrmLossTolerant != nil && TrmLossTolerant()
}

var errDownlinkSwitch = errors.New("downlink controller switch panicked")

// TrmBBR3 reports whether sessions granted trm get BBRv3 rather than BBRv1: cuven-wg-relay sets it to bbr3's rule
// (the gate passed, or the operator's -bbr3-experimental). Nil: BBRv1. Set it before the relay starts.
var TrmBBR3 func() bool

// TrmLossTolerant reports whether sessions granted trm (and not moved to BBRv3 by TrmBBR3) get the loss-tolerant
// controller (core/internal/cc/losstol) rather than BBRv1: cuven-wg-relay sets it from -trm-cc (default losstol).
// Nil: BBRv1, or BBRv3 under TrmBBR3. It takes precedence over TrmBBR3. Set it before the relay starts.
var TrmLossTolerant func() bool

// trmController is the loss-tolerant downlink controller of a session granted trm (TCP-TERM, the lead's decision on
// hs's smoke: with BBR both ends, 1-3 % loss stays near Hysteria 2's band where NewReno collapses): BBRv3 (agile's
// bbr3.NewQUIC) when TrmBBR3 says so, else BBRv1 (the fork's internal/congestion/bbr), and the counter of the
// controller it is. Only trm sessions get it, and only when they were granted no downlink controller of their own
// (tcc, bb3).
func trmController(conn *quic.Conn) (congestion.Controller, func(*RelayCounters) *atomic.Uint64) {
	// The loss-tolerant controller first: -trm-cc losstol is the trm downlink's own switch, while TrmBBR3 follows the
	// relay-wide BBRv3 rule (-bbr3-experimental), which may be on for bb3 grants. -trm-cc bbr1 hands it back.
	if TrmLossTolerant != nil && TrmLossTolerant() {
		if trmRomeFlavour() { // solomon_goodput.go: Rome's losstol flavour, experiment switch, off by default
			return police.Wrap(trmRomeController()), func(c *RelayCounters) *atomic.Uint64 { return &c.CCTrmLossTol }
		}
		// Guarded like the BBRv1 arm (police.Wrap), so the two arms differ only in the controller.
		return police.Wrap(solcc.LossTol()), func(c *RelayCounters) *atomic.Uint64 { return &c.CCTrmLossTol }
	}
	if TrmBBR3 != nil && TrmBBR3() {
		// BBRv3 owns its policer model (shield's bbr3.PolicerModel); police.Wrap leaves BBRv3 unwrapped anyway.
		return ResumedBBR3(conn), func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierCCBBR3 }
	}
	return police.Wrap(solcc.BBRv1()), func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierCCBBR1 }
}

// trmSwitch installs controller on conn (patch 19's Conn.SetCongestionControl); tests replace it.
var trmSwitch = func(conn *quic.Conn, controller congestion.Controller) error {
	return conn.SetCongestionControl(controller)
}

// applyTrmDownlinkWhenConfirmed is applyTrmDownlink for a 快速恢复连接 (0-RTT) session: patch 19 refuses a switch
// before the handshake is confirmed, so it waits for confirmed (the server's HandshakeComplete) in its own goroutine
// and switches then, unless ctx (the session) ends first. done is closed when it has finished (tests).
func (h *relayHub) applyTrmDownlinkWhenConfirmed(ctx context.Context, conn *quic.Conn, granted grant,
	confirmed <-chan struct{}) (done <-chan struct{}) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-confirmed:
			h.applyTrmDownlink(conn, granted)
		case <-ctx.Done():
		}
	}()
	return finished
}

// applyDownlinkWhenConfirmed installs an early (0-RTT) session's granted downlink controller (want: its downlinkCC
// bits) once its handshake is confirmed, unless ctx (the session) ends first: patch 19 refuses a switch before. A
// failed switch falls back to what the session gets without the grant: TCP-TERM's controller when granted trm,
// otherwise the guard (applyGuardDownlink). granted is the session's grant without want (Relay-X never named it).
// done is closed when it has finished.
func (h *relayHub) applyDownlinkWhenConfirmed(ctx context.Context, conn *quic.Conn, granted grant, want NegSet,
	confirmed <-chan struct{}) (done <-chan struct{}) {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-confirmed:
		case <-ctx.Done():
			return
		}
		withCC := granted
		withCC.bits |= want
		if after, _ := h.applyDownlinkCC(conn, withCC, relayHeaders{}); after.bits&downlinkCC != 0 {
			return
		}
		if granted.bits.Has(NegTrm) && h.tcpTerm != nil {
			h.applyTrmDownlink(conn, granted)
			return
		}
		h.applyGuardDownlink(ctx, conn, granted, false)
	}()
	return finished
}

// applyTrmDownlink gives a session granted trm, and no downlink controller, trmController; it reports whether the
// switch took. A failed switch (or a panic) leaves the connection's controller as it was: the session keeps trm on
// the relay-wide controller. Counted per controller in effect (carrier_cc_bbr1, carrier_cc_bbr3).
func (h *relayHub) applyTrmDownlink(conn *quic.Conn, granted grant) bool {
	if !granted.bits.Has(NegTrm) || granted.bits&downlinkCC != 0 || conn == nil {
		return false
	}
	controller, counter := trmController(conn)
	ok := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		return trmSwitch(conn, controller) == nil
	}()
	if ok {
		h.counters.add(counter)
		inner := controller
		if g, wrapped := controller.(interface{ Inner() congestion.Controller }); wrapped {
			inner = g.Inner() // police.Wrap's guard
		}
		if lt, isLT := inner.(losstol.AmbientLossSetter); isLT {
			registerTrmLossTol(conn, lt)
		}
	}
	return ok
}

// trmLossTol maps a trm session's connection to its loss-tolerant downlink controller, so the session's FEC egress
// loss (LOSSY-1's FECLossObserver on the relay port) can be fed to it: trmAmbientLoss. An entry lives as long as
// its connection.
var trmLossTol sync.Map // *quic.Conn → losstol.AmbientLossSetter

func registerTrmLossTol(conn *quic.Conn, lt losstol.AmbientLossSetter) {
	trmLossTol.Store(conn, lt)
	go func() {
		<-conn.Context().Done()
		trmLossTol.Delete(conn)
	}()
}

// trmAmbientLoss gives conn's loss-tolerant downlink controller, if it has one, the path's random loss measured by
// the peer's FEC egress (a fraction). Non-blocking; a no-op for any other session. At the merge with LOSSY-1:
// func (p relayFECPort) AmbientLoss(f float64) { trmAmbientLoss(p.h3.conn, f) }.
func trmAmbientLoss(conn *quic.Conn, f float64) {
	if conn == nil {
		return
	}
	if v, ok := trmLossTol.Load(conn); ok {
		v.(losstol.AmbientLossSetter).SetAmbientLoss(f)
	}
}

// switchDownlink calls DownlinkSwitch with a panic counted as a failed switch: the session was already authorized
// (and exempted from eviction), so a panic left to the HTTP/3 handler's recovery would skip every close and leave the
// connection open until the client idles out.
func switchDownlink(conn *quic.Conn, controller NegBit) (err error) {
	defer func() {
		if recover() != nil {
			err = errDownlinkSwitch
		}
	}()
	return DownlinkSwitch(conn, controller)
}

// GuardDefault, when set, makes the controller a session that was granted no downlink controller (no tcc, bb3 or
// trm) sends with: the relay-wide controller under DESIGN19 LOSSY-3/4's policer- and bufferbloat-aware guard
// (internal/cc/police). cuven-wg-relay sets it with -policer-pacing (default on). Nil: such sessions keep quic-go's
// own relay-wide controller. Set it before the relay starts.
var GuardDefault func() congestion.Controller

// applyGuardDownlink installs GuardDefault on a session granted no downlink controller of its own; an early session's
// once its handshake is confirmed (patch 19 refuses a change before). A failed switch or a panic leaves the
// connection's controller as it was.
func (h *relayHub) applyGuardDownlink(ctx context.Context, conn *quic.Conn, granted grant, early bool) {
	if GuardDefault == nil || conn == nil || granted.bits&downlinkCC != 0 || (granted.bits.Has(NegTrm) && h.tcpTerm != nil) ||
		granted.bits.Has(NegRC) || granted.bits.Has(NegOrd) { // rc and ord installed its own loss-tolerant controller (reliable_carriage.go)
		return
	}
	install := func() {
		defer func() { _ = recover() }()
		_ = trmSwitch(conn, GuardDefault()) // counted in police.ReadStats().Wrapped
	}
	if !early {
		install()
		return
	}
	go func() {
		select {
		case <-conn.HandshakeComplete():
			install()
		case <-ctx.Done():
		}
	}()
}
