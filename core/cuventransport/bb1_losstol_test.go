package cuventransport

import (
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// TestBB1GetsTrmLossTol: with DownLossTolForBB1 on, a trm session's bb1 grant is served by the trm downlink's
// loss-tolerant controller (the grant kept, DownlinkSwitch not called); off (the default), and for a session without
// trm, a relay without TCP-TERM or -trm-cc bbr1, bb1 is plain BBRv1 through DownlinkSwitch, as shipped.
func TestBB1GetsTrmLossTol(t *testing.T) {
	oldSwitch, oldTrm, oldLT, oldOn := trmSwitch, DownlinkSwitch, TrmLossTolerant, DownLossTolForBB1.Load()
	t.Cleanup(func() {
		trmSwitch, DownlinkSwitch, TrmLossTolerant = oldSwitch, oldTrm, oldLT
		DownLossTolForBB1.Store(oldOn)
	})
	var installed congestion.Controller
	trmSwitch = func(_ *quic.Conn, c congestion.Controller) error { installed = c; return nil }
	var switched NegBit
	DownlinkSwitch = func(_ *quic.Conn, c NegBit) error { switched = c; return nil }
	conn := &quic.Conn{}
	for _, c := range []struct {
		name           string
		on, trm, relay bool
		lossTol        bool
		wantLossTol    bool
	}{
		{name: "switch off (shipped)", on: false, trm: true, relay: true, lossTol: true},
		{name: "switch on", on: true, trm: true, relay: true, lossTol: true, wantLossTol: true},
		{name: "no trm grant", on: true, trm: false, relay: true, lossTol: true},
		{name: "relay without TCP-TERM", on: true, trm: true, relay: false, lossTol: true},
		{name: "-trm-cc bbr1", on: true, trm: true, relay: true, lossTol: false},
	} {
		installed, switched = nil, 0
		DownLossTolForBB1.Store(c.on)
		TrmLossTolerant = nil
		if c.lossTol {
			TrmLossTolerant = func() bool { return true }
		}
		h := &relayHub{counters: &RelayCounters{}}
		if c.relay {
			h.tcpTerm = &tcpTermination{}
		}
		bits := NegSetOf(NegBB1)
		if c.trm {
			bits = bits.With(NegTrm)
		}
		got, _ := h.applyDownlinkCC(conn, grant{bits: bits}, relayHeaders{})
		if got.bits != bits {
			t.Errorf("%s: grant %v, want %v kept", c.name, got.bits, bits)
		}
		if c.wantLossTol {
			_, lt := installed.(losstol.AmbientLossSetter)
			if g, ok := installed.(interface{ Inner() congestion.Controller }); ok && !lt {
				_, lt = g.Inner().(losstol.AmbientLossSetter) // police.Wrap's guard
			}
			if !lt || switched != 0 {
				t.Errorf("%s: installed %T (switch called with %v), want the loss-tolerant controller only", c.name, installed, switched)
			}
			if h.counters.CCTrmLossTol.Load() != 1 || h.counters.CarrierDownlinkBBR1.Load() != 0 {
				t.Errorf("%s: counters cc_trm_losstol %d, carrier_downlink_bbr1 %d", c.name,
					h.counters.CCTrmLossTol.Load(), h.counters.CarrierDownlinkBBR1.Load())
			}
			continue
		}
		if installed != nil || switched != NegBB1 || h.counters.CarrierDownlinkBBR1.Load() != 1 {
			t.Errorf("%s: installed %T, switched %v: want plain bb1 through DownlinkSwitch", c.name, installed, switched)
		}
	}
}
